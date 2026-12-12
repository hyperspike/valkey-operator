package v1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ValkeyBackupSpec names the Valkey to back up and where to.
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="a backup's spec cannot change; create another backup"
type ValkeyBackupSpec struct {
	// ValkeyName is the Valkey, in the backup's namespace, to back up.
	// +kubebuilder:validation:MinLength=1
	// +required
	ValkeyName string `json:"valkeyName"`

	// Destination is where the backup is written.
	// +required
	Destination BackupDestination `json:"destination"`

	// ServiceAccountName runs the backup Job as this service account, for
	// credentials it grants the object store, such as an IAM role.
	// +optional
	ServiceAccountName string `json:"serviceAccountName,omitempty"`
}

// BackupDestination is the object store a backup is written to.
type BackupDestination struct {
	// S3 is an S3-compatible object store: AWS S3, MinIO, Ceph, GCS's XML
	// API and others.
	// +required
	S3 S3Destination `json:"s3"`
}

// S3Destination is a bucket in an S3-compatible object store.
type S3Destination struct {
	// Bucket holds the backups.
	// +kubebuilder:validation:MinLength=3
	// +required
	Bucket string `json:"bucket"`

	// Endpoint is the store's host, with a port if it isn't 443 (or 80
	// with insecure). Default: s3.amazonaws.com.
	// +optional
	Endpoint string `json:"endpoint,omitempty"`

	// Region of the bucket, for stores that need it.
	// +optional
	Region string `json:"region,omitempty"`

	// Prefix is put in front of every object's key. A backup's objects
	// are under <prefix>/<namespace>/<backup name>/.
	// +optional
	Prefix string `json:"prefix,omitempty"`

	// Insecure talks to the store over plain HTTP.
	// +optional
	Insecure bool `json:"insecure,omitempty"`

	// CredentialsSecret names a Secret, in the backup's namespace, with
	// the keys AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (and optionally
	// AWS_SESSION_TOKEN). Without it the backup Job uses the credentials
	// its environment provides, such as an IAM role for its service
	// account.
	// +optional
	CredentialsSecret *corev1.LocalObjectReference `json:"credentialsSecret,omitempty"`
}

// BackupSucceededCondition is a ValkeyBackup's condition: Unknown while it
// waits or runs, True once every shard is stored, False if it failed. Its
// reason is the backup's state.
const BackupSucceededCondition = "Succeeded"

// The states of a ValkeyBackup: the reasons of its Succeeded condition.
const (
	BackupPending   = "Pending"
	BackupRunning   = "Running"
	BackupCompleted = "Completed"
	BackupFailed    = "Failed"
)

// ValkeyBackupStatus is what a backup took and how it went.
type ValkeyBackupStatus struct {
	// Conditions: Succeeded, whose reason is Pending, Running, Completed or
	// Failed, and whose message says why a backup waits or failed.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// StartedAt is when the backup Job was created.
	// +optional
	StartedAt *metav1.Time `json:"startedAt,omitempty"`

	// CompletedAt is when the backup completed or failed.
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`

	// Location is the URL of the backup's objects: s3://<bucket>/<path>/.
	// +optional
	Location string `json:"location,omitempty"`

	// Standalone is true for a backup of a standalone server.
	// +optional
	Standalone bool `json:"standalone,omitempty"`

	// Shards are the shards backed up, one RDB file each, in slot order.
	// +optional
	// +listType=map
	// +listMapKey=index
	Shards []BackupShard `json:"shards,omitempty"`

	// ObservedGeneration is the generation the status is about.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// BackupShard is one shard of a backup.
type BackupShard struct {
	// Index is the shard's place in slot order, from 0.
	// +required
	Index int32 `json:"index"`
	// Slots are the hash slots the shard owned, as in status.nodes:
	// "0-5460" or "0-100,200-300".
	// Empty for a standalone server.
	// +optional
	Slots string `json:"slots,omitempty"`
	// Pod is the pod the RDB was read from: a synced replica if the shard
	// had one, or else its primary.
	// +optional
	Pod string `json:"pod,omitempty"`
	// Key is the object's key in the bucket.
	// +optional
	Key string `json:"key,omitempty"`
	// Bytes is the size of the RDB file.
	// +optional
	Bytes int64 `json:"bytes,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=vkb
// +kubebuilder:printcolumn:name="Valkey",type=string,JSONPath=`.spec.valkeyName`
// +kubebuilder:printcolumn:name="State",type=string,JSONPath=`.status.conditions[?(@.type=="Succeeded")].reason`
// +kubebuilder:printcolumn:name="Location",type=string,JSONPath=`.status.location`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// ValkeyBackup is one backup of a Valkey: an RDB file per shard in an object
// store, and the slots each shard owned.
type ValkeyBackup struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec ValkeyBackupSpec `json:"spec"`
	// +optional
	Status ValkeyBackupStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ValkeyBackupList contains a list of ValkeyBackup.
type ValkeyBackupList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ValkeyBackup `json:"items"`
}

// ValkeyScheduledBackupSpec takes a backup on a schedule.
type ValkeyScheduledBackupSpec struct {
	// Schedule is a cron expression, in the operator's time zone (UTC
	// unless set otherwise): "0 3 * * *" is every day at 03:00. The
	// descriptors @hourly, @daily, @weekly and @every <duration> work too.
	// +kubebuilder:validation:MinLength=1
	// +required
	Schedule string `json:"schedule"`

	// Template is the spec of each backup it takes.
	// +required
	Template ValkeyBackupSpec `json:"template"`

	// Keep is how many completed backups to keep. Older ones are deleted,
	// as objects in the cluster; their files stay in the bucket, for the
	// bucket's lifecycle rules to expire. Failed backups count separately:
	// the last 3 are kept.
	// +kubebuilder:default:=7
	// +kubebuilder:validation:Minimum=1
	// +optional
	Keep int32 `json:"keep,omitempty"`

	// Suspend stops taking new backups.
	// +optional
	Suspend bool `json:"suspend,omitempty"`
}

// ValkeyScheduledBackupStatus is when backups were taken.
type ValkeyScheduledBackupStatus struct {
	// LastScheduleTime is when the last backup was created.
	// +optional
	LastScheduleTime *metav1.Time `json:"lastScheduleTime,omitempty"`
	// LastBackup is the name of the last backup created.
	// +optional
	LastBackup string `json:"lastBackup,omitempty"`
	// NextScheduleTime is when the next backup is due.
	// +optional
	NextScheduleTime *metav1.Time `json:"nextScheduleTime,omitempty"`
	// Conditions: Ready is False when the schedule can't be parsed.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// ObservedGeneration is the generation the status is about.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=vksb
// +kubebuilder:printcolumn:name="Schedule",type=string,JSONPath=`.spec.schedule`
// +kubebuilder:printcolumn:name="Last",type=date,JSONPath=`.status.lastScheduleTime`
// +kubebuilder:printcolumn:name="Next",type=date,JSONPath=`.status.nextScheduleTime`

// ValkeyScheduledBackup takes ValkeyBackups on a schedule and keeps the
// latest.
type ValkeyScheduledBackup struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec ValkeyScheduledBackupSpec `json:"spec"`
	// +optional
	Status ValkeyScheduledBackupStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ValkeyScheduledBackupList contains a list of ValkeyScheduledBackup.
type ValkeyScheduledBackupList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ValkeyScheduledBackup `json:"items"`
}

// RestoreSpec restores a new Valkey from a backup.
type RestoreSpec struct {
	// BackupName is a Completed ValkeyBackup in the Valkey's namespace. The
	// Valkey must have as many shards as the backup.
	// +kubebuilder:validation:MinLength=1
	// +required
	BackupName string `json:"backupName"`
}

// State is the reason of the backup's Succeeded condition: Pending,
// Running, Completed or Failed.
func (b *ValkeyBackup) State() string {
	for _, c := range b.Status.Conditions {
		if c.Type == BackupSucceededCondition {
			return c.Reason
		}
	}
	return BackupPending
}

// Done reports whether the backup completed or failed.
func (b *ValkeyBackup) Done() bool {
	s := b.State()
	return s == BackupCompleted || s == BackupFailed
}
