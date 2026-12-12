package controller

import (
	"context"
	"fmt"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// RestoredCondition follows a restore (spec.restore): False while the
// Valkey waits for its backup or loads it, True once the restored cluster
// is ready.
const RestoredCondition = "Restored"

// restoreWait is how soon a Valkey waiting for its backup looks again.
const restoreWait = 15 * time.Second

// prepareRestore readies a restore before the StatefulSet is created: it
// writes the ConfigMap and Secret that tell the restore init container what
// to load. Until the backup has completed and matches the Valkey, it
// returns a reason to wait, and the StatefulSet isn't created. Once the
// restored cluster is ready it deletes them, so a pod that later starts on
// an empty volume syncs from its shard instead of loading the backup again.
func (r *ValkeyReconciler) prepareRestore(ctx context.Context, valkey *hyperv1.Valkey) (string, error) {
	if valkey.Spec.Restore == nil || meta.IsStatusConditionTrue(valkey.Status.Conditions, RestoredCondition) {
		return "", nil
	}
	if valkey.Status.Ready {
		for _, obj := range []client.Object{&corev1.ConfigMap{}, &corev1.Secret{}} {
			obj.SetName(resources.RestoreName(valkey))
			obj.SetNamespace(valkey.Namespace)
			if err := r.Delete(ctx, obj); client.IgnoreNotFound(err) != nil {
				return "", err
			}
		}
		setRestoredCondition(valkey, metav1.ConditionTrue, "Restored",
			fmt.Sprintf("restored from backup %s", valkey.Spec.Restore.BackupName))
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Restored", "Restore",
			"Restored from backup %s", valkey.Spec.Restore.BackupName)
		return "", nil
	}
	// Only before the pods exist: the files must be there when they first
	// start, and never written for pods that already hold data.
	sts := &appsv1.StatefulSet{}
	err := r.Get(ctx, client.ObjectKey{Namespace: valkey.Namespace, Name: valkey.Name}, sts)
	if err == nil {
		return "", nil
	}
	if !apierrors.IsNotFound(err) {
		return "", err
	}
	b := &hyperv1.ValkeyBackup{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: valkey.Namespace, Name: valkey.Spec.Restore.BackupName}, b); err != nil {
		if apierrors.IsNotFound(err) {
			return r.waitRestore(valkey, "BackupNotFound", fmt.Sprintf("ValkeyBackup %s not found", valkey.Spec.Restore.BackupName)), nil
		}
		return "", err
	}
	if b.State() != hyperv1.BackupCompleted {
		return r.waitRestore(valkey, "BackupNotCompleted", fmt.Sprintf("ValkeyBackup %s is %s, not Completed",
			b.Name, b.State())), nil
	}
	if shards := resources.ShardCount(valkey); int(shards) != len(b.Status.Shards) {
		return r.waitRestore(valkey, "ShardMismatch", fmt.Sprintf("ValkeyBackup %s has %d shards; the Valkey has %d",
			b.Name, len(b.Status.Shards), shards)), nil
	}
	cm, err := resources.RestoreConfigMap(valkey, b)
	if err != nil {
		return r.waitRestore(valkey, "InvalidBackup", err.Error()), nil
	}
	if ref := b.Spec.Destination.S3.CredentialsSecret; ref != nil {
		creds := &corev1.Secret{}
		if err := r.apiReader().Get(ctx, client.ObjectKey{Namespace: valkey.Namespace, Name: ref.Name}, creds); err != nil {
			if apierrors.IsNotFound(err) {
				return r.waitRestore(valkey, "CredentialsNotFound", fmt.Sprintf("Secret %s not found", ref.Name)), nil
			}
			return "", err
		}
		if _, err := r.applyChild(ctx, valkey, resources.RestoreSecret(valkey, creds)); err != nil {
			return "", err
		}
	}
	if _, err := r.applyChild(ctx, valkey, cm); err != nil {
		return "", err
	}
	setRestoredCondition(valkey, metav1.ConditionFalse, "Restoring",
		fmt.Sprintf("loading backup %s (%s)", b.Name, b.Status.Location))
	return "", nil
}

func (r *ValkeyReconciler) waitRestore(valkey *hyperv1.Valkey, reason, msg string) string {
	setRestoredCondition(valkey, metav1.ConditionFalse, reason, msg)
	return msg
}

func setRestoredCondition(valkey *hyperv1.Valkey, status metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&valkey.Status.Conditions, metav1.Condition{
		Type: RestoredCondition, Status: status, Reason: reason, Message: msg, ObservedGeneration: valkey.Generation,
	})
}
