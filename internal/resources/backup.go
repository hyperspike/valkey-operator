package resources

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"strconv"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/backup"
)

const (
	// BackupComponent labels a backup Job's pod. It carries the Valkey's
	// instance labels, so the Valkey's network policy lets it in, but not
	// the component the Services select.
	BackupComponent = "backup"
	// BackupLabel names the ValkeyBackup a Job belongs to.
	BackupLabel = "hyperspike.io/backup"
	// BackupShardsAnnotation is the JSON list of shards a backup Job takes,
	// so the backup's status can be rebuilt from its Job.
	BackupShardsAnnotation = "hyperspike.io/backup-shards"

	backupTLSMountPath = "/etc/valkey/certs"
)

// BackupJobName is the name of a backup's Job. It is also a label value, so
// it is kept to 63 characters.
func BackupJobName(b *hyperv1.ValkeyBackup) string {
	return shortName(b.Name, "-backup")
}

// shortName is name+suffix, cut to 63 characters with a hash of the name in
// place of what was cut.
func shortName(name, suffix string) string {
	if len(name)+len(suffix) <= 63 {
		return name + suffix
	}
	sum := sha256.Sum256([]byte(name))
	h := hex.EncodeToString(sum[:])[:8]
	return name[:63-len(suffix)-len(h)-1] + "-" + h + suffix
}

// BackupPrefix is where a backup's objects go in the bucket.
func BackupPrefix(b *hyperv1.ValkeyBackup) string {
	return path.Join(b.Spec.Destination.S3.Prefix, b.Namespace, b.Name)
}

// BackupLocation is the URL of a backup's objects.
func BackupLocation(b *hyperv1.ValkeyBackup) string {
	return "s3://" + b.Spec.Destination.S3.Bucket + "/" + BackupPrefix(b) + "/"
}

// BackupShardKey is the object key of shard i's RDB file.
func BackupShardKey(b *hyperv1.ValkeyBackup, i int) string {
	return path.Join(BackupPrefix(b), "shard-"+strconv.Itoa(i)+".rdb")
}

// BackupManifest is what the backup Job writes next to the RDB files, so a
// backup can be understood from the bucket alone.
type BackupManifest struct {
	Namespace  string                `json:"namespace"`
	Valkey     string                `json:"valkey"`
	Backup     string                `json:"backup"`
	Created    metav1.Time           `json:"created"`
	Standalone bool                  `json:"standalone,omitempty"`
	Shards     []hyperv1.BackupShard `json:"shards"`
}

// BackupCredentials is how the backup Job authenticates to the nodes: the
// user, and the auth.conf Secret key holding its password ("" for none).
type BackupCredentials struct {
	User        string
	PasswordKey string
}

// s3SessionToken is the optional one of the s3CredentialKeys.
const s3SessionToken = "AWS_SESSION_TOKEN" // #nosec G101 -- an environment variable name, not a credential

// s3CredentialKeys are the keys of a backup's credentials Secret.
var s3CredentialKeys = []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", s3SessionToken}

// s3Env is the object store's environment, shared by the backup Job and the
// restore init container.
func s3Env(d hyperv1.S3Destination) []corev1.EnvVar {
	env := []corev1.EnvVar{
		{Name: backup.EnvS3Bucket, Value: d.Bucket},
		{Name: backup.EnvS3Endpoint, Value: d.Endpoint},
		{Name: backup.EnvS3Region, Value: d.Region},
		{Name: backup.EnvS3Insecure, Value: strconv.FormatBool(d.Insecure)},
	}
	if d.CredentialsSecret != nil {
		for _, k := range s3CredentialKeys {
			env = append(env, corev1.EnvVar{Name: k, ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: *d.CredentialsSecret,
				Key:                  k,
				Optional:             ptr.To(k == s3SessionToken),
			}}})
		}
	}
	return env
}

func sidecarImage(valkey *hyperv1.Valkey, cfg *globalcfg.Config) string {
	if valkey.Spec.ExporterImage != "" {
		return valkey.Spec.ExporterImage
	}
	return cfg.SidecarImage
}

func restrictedSecurityContext() *corev1.SecurityContext {
	return &corev1.SecurityContext{
		AllowPrivilegeEscalation: ptr.To(false),
		ReadOnlyRootFilesystem:   ptr.To(true),
		RunAsNonRoot:             ptr.To(true),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{capabilityAll}},
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}
}

// BackupJob is the Job that reads each shard's RDB file from the node in
// targets and writes it to the backup's bucket.
func BackupJob(b *hyperv1.ValkeyBackup, valkey *hyperv1.Valkey, cfg *globalcfg.Config, shards []hyperv1.BackupShard,
	targets []backup.Target, cred BackupCredentials, now metav1.Time) (*batchv1.Job, error) {
	shardsJSON, err := json.Marshal(shards)
	if err != nil {
		return nil, err
	}
	targetsJSON, err := json.Marshal(targets)
	if err != nil {
		return nil, err
	}
	manifest, err := json.Marshal(BackupManifest{
		Namespace: b.Namespace, Valkey: valkey.Name, Backup: b.Name, Created: now,
		Standalone: valkey.Spec.Standalone, Shards: shards,
	})
	if err != nil {
		return nil, err
	}
	labels := map[string]string{
		LabelName:                     Valkey,
		"app.kubernetes.io/instance":  valkey.Name,
		"app.kubernetes.io/component": BackupComponent,
		BackupLabel:                   b.Name,
	}
	env := []corev1.EnvVar{
		{Name: backup.EnvTargets, Value: string(targetsJSON)},
		{Name: backup.EnvManifest, Value: string(manifest)},
		{Name: backup.EnvManifestKey, Value: path.Join(BackupPrefix(b), "manifest.json")},
	}
	env = append(env, s3Env(b.Spec.Destination.S3)...)
	if cred.User != "" {
		env = append(env, corev1.EnvVar{Name: backup.EnvUser, Value: cred.User})
	}
	if cred.PasswordKey != "" {
		env = append(env, authSecretEnv(valkey, backup.EnvPassword, cred.PasswordKey))
	}
	c := corev1.Container{
		Name:            BackupComponent,
		Image:           sidecarImage(valkey, cfg),
		ImagePullPolicy: corev1.PullIfNotPresent,
		Args:            []string{"backup"},
		Env:             env,
		SecurityContext: restrictedSecurityContext(),
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{"cpu": resource.MustParse("50m"), "memory": resource.MustParse("64Mi")},
			Limits:   corev1.ResourceList{"memory": resource.MustParse("512Mi")},
		},
		TerminationMessagePolicy: corev1.TerminationMessageReadFile,
	}
	var volumes []corev1.Volume
	if valkey.Spec.TLS {
		c.Env = append(c.Env, corev1.EnvVar{Name: backup.EnvTLSCA, Value: backupTLSMountPath + "/ca.crt"})
		if valkey.Spec.TLSClientAuth != nil {
			// The pods' own certificate, which the probes present too.
			c.Env = append(c.Env,
				corev1.EnvVar{Name: backup.EnvTLSCert, Value: backupTLSMountPath + "/tls.crt"},
				corev1.EnvVar{Name: backup.EnvTLSKey, Value: backupTLSMountPath + "/tls.key"})
		}
		c.VolumeMounts = []corev1.VolumeMount{{Name: tlsVolumeName, MountPath: backupTLSMountPath, ReadOnly: true}}
		volumes = []corev1.Volume{{Name: tlsVolumeName, VolumeSource: corev1.VolumeSource{
			Secret: &corev1.SecretVolumeSource{SecretName: valkey.Name + "-tls"},
		}}}
	}
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:        BackupJobName(b),
			Namespace:   b.Namespace,
			Labels:      labels,
			Annotations: map[string]string{BackupShardsAnnotation: string(shardsJSON)},
		},
		Spec: batchv1.JobSpec{
			BackoffLimit: ptr.To[int32](2),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					RestartPolicy:      corev1.RestartPolicyNever,
					ServiceAccountName: b.Spec.ServiceAccountName,
					ImagePullSecrets:   imagePullSecrets(valkey),
					Containers:         []corev1.Container{c},
					Volumes:            volumes,
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot:   ptr.To(true),
						SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
					},
				},
			},
		},
	}, nil
}

// RestoreName names the ConfigMap and the Secret that tell a restoring
// Valkey's pods what to load: the RDB file of each shard, the bucket, and
// its credentials. The operator deletes both once the restored cluster is
// ready.
func RestoreName(valkey *hyperv1.Valkey) string {
	return valkey.Name + "-restore"
}

// RestoreConfigMap lists the RDB files of b, by shard, and the bucket they
// are in, as the restore init container's environment.
func RestoreConfigMap(valkey *hyperv1.Valkey, b *hyperv1.ValkeyBackup) (*corev1.ConfigMap, error) {
	keys := make([]string, len(b.Status.Shards))
	for _, s := range b.Status.Shards {
		if int(s.Index) >= len(keys) || s.Key == "" {
			return nil, fmt.Errorf("backup %s has no file for shard %d", b.Name, s.Index)
		}
		keys[s.Index] = s.Key
	}
	raw, err := json.Marshal(keys)
	if err != nil {
		return nil, err
	}
	data := map[string]string{backup.EnvRestoreKeys: string(raw)}
	for _, e := range s3Env(b.Spec.Destination.S3) {
		if e.ValueFrom == nil {
			data[e.Name] = e.Value
		}
	}
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: RestoreName(valkey), Namespace: valkey.Namespace, Labels: Labels(valkey)},
		Data:       data,
	}, nil
}

// RestoreSecret holds the bucket's credentials, copied from the backup's
// credentials Secret, as the restore init container's environment.
func RestoreSecret(valkey *hyperv1.Valkey, creds *corev1.Secret) *corev1.Secret {
	data := map[string][]byte{}
	for _, k := range s3CredentialKeys {
		if v, ok := creds.Data[k]; ok {
			data[k] = v
		}
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: RestoreName(valkey), Namespace: valkey.Namespace, Labels: Labels(valkey)},
		Data:       data,
	}
}

// restoreInitContainer loads a backup's RDB file into an empty data
// directory before the server starts. Everything it needs comes from the
// restore ConfigMap and Secret, optionally: once the operator deletes them,
// it does nothing, so a pod that later starts on an empty volume syncs from
// its shard instead of loading old data. The pod template itself doesn't
// name the backup, so deleting the backup doesn't roll the pods.
func restoreInitContainer(valkey *hyperv1.Valkey, cfg *globalcfg.Config) corev1.Container {
	sc := restrictedSecurityContext()
	// It writes files the server must own.
	sc.RunAsUser = getRunAsUser(valkey)
	sc.RunAsGroup = getRunAsGroup(valkey)
	if sc.RunAsUser == nil {
		sc.RunAsNonRoot = nil
	}
	ref := corev1.LocalObjectReference{Name: RestoreName(valkey)}
	var env []corev1.EnvVar
	if PerNode(valkey) {
		// Every node's pod is <name>-i-0: its shard comes from its node label,
		// read through the downward API so that each node's template is alike.
		env = []corev1.EnvVar{{Name: backup.EnvRestoreNode, ValueFrom: &corev1.EnvVarSource{
			FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.labels['" + NodeLabel + "']"},
		}}}
	}
	return corev1.Container{
		Name:            "restore",
		Image:           sidecarImage(valkey, cfg),
		ImagePullPolicy: corev1.PullIfNotPresent,
		Args:            []string{"restore", "--dir", dataMountPath},
		Env:             env,
		EnvFrom: []corev1.EnvFromSource{
			{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: ref, Optional: ptr.To(true)}},
			{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: ref, Optional: ptr.To(true)}},
		},
		SecurityContext: sc,
		Resources:       getInitContainerResourceRequirements(),
		VolumeMounts:    []corev1.VolumeMount{{Name: DataVolumeName, MountPath: dataMountPath}},
	}
}
