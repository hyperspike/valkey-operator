package resources

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
	"hyperspike.io/valkey-operator/internal/backup"
)

func TestBackupNames(t *testing.T) {
	b := &hyperv1.ValkeyBackup{}
	b.Name, b.Namespace = "nightly", "prod"
	b.Spec.Destination.S3 = hyperv1.S3Destination{Bucket: "bk", Prefix: "valkey"}
	if got := BackupShardKey(b, 2); got != "valkey/prod/nightly/shard-2.rdb" {
		t.Fatal(got)
	}
	if got := BackupLocation(b); got != "s3://bk/valkey/prod/nightly/" {
		t.Fatal(got)
	}
	b.Name = strings.Repeat("x", 70)
	n := BackupJobName(b)
	if len(n) > 63 || !strings.HasSuffix(n, "-backup") {
		t.Fatalf("%q", n)
	}
	b.Name = strings.Repeat("x", 69) + "y"
	if BackupJobName(b) == n {
		t.Fatal("two long names cut to the same Job name")
	}
}

func TestBackupJob(t *testing.T) {
	v := &hyperv1.Valkey{}
	v.Name, v.Namespace = "vk", "prod"
	v.Spec.TLS = true
	v.Spec.TLSClientAuth = &hyperv1.TLSClientAuthSpec{Mode: hyperv1.TLSClientAuthRequired}
	b := &hyperv1.ValkeyBackup{}
	b.Name, b.Namespace = "nightly", "prod"
	b.Spec.Destination.S3 = hyperv1.S3Destination{Bucket: "bk", CredentialsSecret: &corev1.LocalObjectReference{Name: "s3"}}
	job, err := BackupJob(b, v, &globalcfg.Config{SidecarImage: "sidecar:1"}, []hyperv1.BackupShard{{Index: 0}},
		[]backup.Target{{Index: 0, Addr: "vk-1.vk-headless.prod.svc.cluster.local:6379"}},
		BackupCredentials{User: ReplicationUser, PasswordKey: AuthConfReplicationKey}, metav1.Now())
	if err != nil {
		t.Fatal(err)
	}
	pod := job.Spec.Template
	// Let in by the network policy, but not selected by the Services.
	if pod.Labels["app.kubernetes.io/instance"] != "vk" || pod.Labels["app.kubernetes.io/component"] != BackupComponent {
		t.Fatalf("labels %v", pod.Labels)
	}
	c := pod.Spec.Containers[0]
	env := map[string]corev1.EnvVar{}
	for _, e := range c.Env {
		env[e.Name] = e
	}
	if env[backup.EnvUser].Value != ReplicationUser ||
		env[backup.EnvPassword].ValueFrom.SecretKeyRef.Key != AuthConfReplicationKey ||
		env[backup.EnvPassword].ValueFrom.SecretKeyRef.Name != AuthConfSecretName(v) {
		t.Fatalf("credentials %+v %+v", env[backup.EnvUser], env[backup.EnvPassword])
	}
	if env[backup.EnvTLSCA].Value == "" || env[backup.EnvTLSCert].Value == "" ||
		env["AWS_ACCESS_KEY_ID"].ValueFrom.SecretKeyRef.Name != "s3" {
		t.Fatalf("env %+v", c.Env)
	}
	if c.Image != "sidecar:1" || c.Args[0] != "backup" || pod.Spec.RestartPolicy != corev1.RestartPolicyNever {
		t.Fatalf("container %+v", c)
	}
}

func TestRestoreInitContainer(t *testing.T) {
	v := &hyperv1.Valkey{}
	v.Name, v.Namespace = "vk", "prod"
	v.Spec.Shards = 3
	cfg := &globalcfg.Config{SidecarImage: "sidecar:1", ValkeyImage: "valkey:1"}
	if sts := StatefulSet(v, StatefulSetOptions{Config: cfg}); len(sts.Spec.Template.Spec.InitContainers) != 0 {
		t.Fatal("an init container without restore")
	}
	v.Spec.Restore = &hyperv1.RestoreSpec{BackupName: "nightly"}
	sts := StatefulSet(v, StatefulSetOptions{Config: cfg})
	ic := sts.Spec.Template.Spec.InitContainers
	if len(ic) != 1 || ic[0].Name != "restore" || len(ic[0].EnvFrom) != 2 ||
		!*ic[0].EnvFrom[0].ConfigMapRef.Optional || ic[0].EnvFrom[0].ConfigMapRef.Name != "vk-restore" {
		t.Fatalf("init containers %+v", ic)
	}
	// The template doesn't name the backup: deleting it rolls nothing.
	for _, e := range ic[0].Env {
		t.Fatalf("env from the template: %+v", e)
	}
	// PerNode: the shard comes from the node label, alike on every node.
	v.Spec.WorkloadModel = hyperv1.WorkloadPerNode
	env := StatefulSet(v, StatefulSetOptions{Config: cfg}).Spec.Template.Spec.InitContainers[0].Env
	if len(env) != 1 || env[0].Name != backup.EnvRestoreNode || env[0].ValueFrom == nil ||
		env[0].ValueFrom.FieldRef.FieldPath != "metadata.labels['"+NodeLabel+"']" {
		t.Fatalf("PerNode restore env %+v", env)
	}
	v.Spec.WorkloadModel = ""

	b := &hyperv1.ValkeyBackup{}
	b.Name = "nightly"
	b.Spec.Destination.S3 = hyperv1.S3Destination{Bucket: "bk", Endpoint: "s3.local:9000", Insecure: true}
	b.Status.Shards = []hyperv1.BackupShard{{Index: 1, Key: "k1"}, {Index: 0, Key: "k0"}}
	cm, err := RestoreConfigMap(v, b)
	if err != nil {
		t.Fatal(err)
	}
	if cm.Data[backup.EnvRestoreKeys] != `["k0","k1"]` || cm.Data[backup.EnvS3Bucket] != "bk" ||
		cm.Data[backup.EnvS3Insecure] != "true" {
		t.Fatalf("%v", cm.Data)
	}
	b.Status.Shards = []hyperv1.BackupShard{{Index: 1, Key: "k1"}}
	if _, err := RestoreConfigMap(v, b); err == nil {
		t.Fatal("a backup missing shard 0 was accepted")
	}
}
