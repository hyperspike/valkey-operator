/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package resources

import (
	"crypto/sha1" // #nosec G505 -- a Sentinel ID is 40 hex digits, not a secret
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

// A Valkey with sentinel runs three workloads:
//
//   - the servers, in the Valkey's StatefulSet: a standalone primary and its
//     replicas. Each starts through replication.sh, which asks the Sentinels
//     which server is the primary and starts as its replica, or as it.
//   - the Sentinels, in the <name>-sentinel StatefulSet, which watch the
//     primary and fail it over. Each starts through sentinel.sh, which asks
//     the other Sentinels (or else the servers) which server is the primary.
//   - HAProxy, in the <name>-haproxy Deployment, behind the Valkey's own
//     Service. It sends every connection to the server that says it is the
//     primary and that a quorum of Sentinels names.
//
// Every server and Sentinel is known by its stable DNS name under its
// headless Service, never by a pod IP: Sentinel keeps the addresses it
// learns, and a pod comes back with a new IP. Each Sentinel's ID is derived
// from the Valkey's UID and its pod name, so one that restarts with a blank
// configuration is the same Sentinel to the others, rather than a new one
// that leaves the old one counted in the majority a failover needs.

// The Sentinels' and HAProxy's components, ports and names.
const (
	ValkeySentinel      = "valkey-sentinel"
	ValkeyHAProxy       = "valkey-haproxy"
	SentinelPort        = 26379
	SentinelPortName    = "tcp-sentinel"
	DefaultHAProxyImage = "haproxy:3.4.10-alpine"
	// DefaultSentinelMasterName is the master name Sentinel clients
	// default to.
	DefaultSentinelMasterName = "mymaster"

	// HAProxyReplicaPort is where HAProxy takes the read-only clients of
	// the <name>-replicas Service, which it sends to a replica.
	HAProxyReplicaPort     = 6380
	haproxyReplicaPortName = "tcp-replicas"
	haproxyHealthPort      = 8888
	haproxyHealthPortName  = "http-health"
	// SentinelStateKey is the state ConfigMap's key with the server last
	// known to be the primary, which the servers and Sentinels start from
	// when no Sentinel can tell them: on waking from hibernation, or after
	// every pod stopped at once.
	SentinelStateKey = "primary"
	sentinelStateDir = "/sentinel/state"
	haproxyConfigDir = "/usr/local/etc/haproxy"
	sentinelConfDir  = "/sentinel/conf"
	// SentinelEnvKey is the scripts ConfigMap's key with the topology the
	// servers' and Sentinels' scripts read: the hosts, the master name and
	// the quorum. A directory mount, so it changes in running pods without
	// restarting them.
	SentinelEnvKey = "sentinel.env"

	// SentinelConfigVersionAnnotation is the resourceVersion of the
	// Sentinels' config Secret on their pod template: a change to the
	// Secret restarts them on it. Not a hash of it, which would put a
	// digest of its passwords where anyone who can read pods sees it.
	SentinelConfigVersionAnnotation = "hyperspike.io/sentinel-config-version"
	// HAProxyConfigVersionAnnotation is the same for HAProxy.
	HAProxyConfigVersionAnnotation = "hyperspike.io/haproxy-config-version"

	// haproxyUID is the haproxy user of the official image.
	haproxyUID int64 = 99
)

// Sentinel reports whether the Valkey runs with Sentinel.
func Sentinel(valkey *hyperv1.Valkey) bool { return valkey.Spec.Sentinel != nil }

// SentinelName names the Sentinels' StatefulSet, Service, config Secret and
// budget.
func SentinelName(valkey *hyperv1.Valkey) string { return valkey.Name + "-sentinel" }

// SentinelHeadlessName names the Sentinels' headless Service.
func SentinelHeadlessName(valkey *hyperv1.Valkey) string { return valkey.Name + "-sentinel-headless" }

// HAProxyName names HAProxy's Deployment, config Secret and budget.
func HAProxyName(valkey *hyperv1.Valkey) string { return valkey.Name + "-haproxy" }

// SentinelStateName names the ConfigMap with the last known primary.
func SentinelStateName(valkey *hyperv1.Valkey) string {
	if !Sentinel(valkey) {
		return valkey.Name + "-primary-state"
	}
	return valkey.Name + "-sentinel-state"
}

// ReplicasServiceName names the Service read-only clients connect to.
func ReplicasServiceName(valkey *hyperv1.Valkey) string { return valkey.Name + "-replicas" }

// SentinelPodName is Sentinel i's pod.
func SentinelPodName(valkey *hyperv1.Valkey, i int) string {
	return fmt.Sprintf("%s-%d", SentinelName(valkey), i)
}

// svcSuffix is the domain of the Valkey's namespace: .<namespace>.svc.<domain>.
func svcSuffix(valkey *hyperv1.Valkey) string {
	return "." + valkey.Namespace + ".svc." + ClusterDomain(valkey)
}

// ServerHost is the DNS name server i is known by: its pod's under the
// headless Service. It is what the server announces as a replica, and
// what the Sentinels report as the primary's address.
func ServerHost(valkey *hyperv1.Valkey, i int) string {
	return PodName(valkey, i) + "." + valkey.Name + "-headless" + svcSuffix(valkey)
}

// SentinelHost is the DNS name Sentinel i announces.
func SentinelHost(valkey *hyperv1.Valkey, i int) string {
	return SentinelPodName(valkey, i) + "." + SentinelHeadlessName(valkey) + svcSuffix(valkey)
}

// SentinelID is the ID of the Sentinel in pod: sentinel.sh computes the
// same, from SENTINEL_ID_SALT and its pod name.
func SentinelID(valkey *hyperv1.Valkey, pod string) string {
	sum := sha1.Sum([]byte(string(valkey.UID) + "/" + pod)) // #nosec G401 -- an ID, not a secret
	return hex.EncodeToString(sum[:])
}

// SentinelReplicas is the number of Sentinels.
func SentinelReplicas(valkey *hyperv1.Valkey) int32 {
	if s := valkey.Spec.Sentinel; s != nil && s.Replicas != nil && *s.Replicas > 0 {
		return *s.Replicas
	}
	return 3
}

// SentinelQuorum is how many Sentinels must find the primary down: a
// majority of them unless spec.sentinel.quorum says otherwise.
func SentinelQuorum(valkey *hyperv1.Valkey) int32 {
	n := SentinelReplicas(valkey)
	if s := valkey.Spec.Sentinel; s != nil && s.Quorum != nil && *s.Quorum > 0 {
		return min(*s.Quorum, n)
	}
	return n/2 + 1
}

// SentinelMasterName is the name the Sentinels monitor the primary by.
func SentinelMasterName(valkey *hyperv1.Valkey) string {
	if s := valkey.Spec.Sentinel; s != nil && s.MasterName != "" {
		return s.MasterName
	}
	return DefaultSentinelMasterName
}

// SentinelDownAfter is spec.sentinel.downAfterMilliseconds, or 10s.
func SentinelDownAfter(valkey *hyperv1.Valkey) int32 {
	if s := valkey.Spec.Sentinel; s != nil && s.DownAfterMilliseconds != nil && *s.DownAfterMilliseconds > 0 {
		return *s.DownAfterMilliseconds
	}
	return 10000
}

func sentinelFailoverTimeout(valkey *hyperv1.Valkey) int32 {
	if s := valkey.Spec.Sentinel; s != nil && s.FailoverTimeout != nil && *s.FailoverTimeout > 0 {
		return *s.FailoverTimeout
	}
	return 180000
}

// HAProxyReplicas is the number of HAProxy pods.
func HAProxyReplicas(valkey *hyperv1.Valkey) int32 {
	if h := haproxySpec(valkey); h != nil && h.Replicas != nil && *h.Replicas > 0 {
		return *h.Replicas
	}
	return 2
}

func haproxySpec(valkey *hyperv1.Valkey) *hyperv1.HAProxySpec {
	if valkey.Spec.Sentinel == nil {
		return nil
	}
	return valkey.Spec.Sentinel.HAProxy
}

func haproxyImage(valkey *hyperv1.Valkey) string {
	if h := haproxySpec(valkey); h != nil && h.Image != "" {
		return h.Image
	}
	return DefaultHAProxyImage
}

func sentinelImage(valkey *hyperv1.Valkey, cfg *globalcfg.Config) string {
	switch {
	case valkey.Spec.Sentinel != nil && valkey.Spec.Sentinel.Image != "":
		return valkey.Spec.Sentinel.Image
	case valkey.Spec.Image != "":
		return valkey.Spec.Image
	case cfg != nil:
		return cfg.ValkeyImage
	}
	return ""
}

// componentLabels are the Valkey's labels with another component.
func componentLabels(valkey *hyperv1.Valkey, component string) map[string]string {
	l := Labels(valkey)
	l["app.kubernetes.io/component"] = component
	return l
}

// SentinelEnv is the scripts ConfigMap's sentinel.env: shell assignments of
// the topology. Every value is a DNS name, a number or a master name
// (letters, digits, dots, dashes and underscores), so none needs quoting
// beyond the double quotes around the lists.
func SentinelEnv(valkey *hyperv1.Valkey) string {
	servers := make([]string, PodCount(valkey))
	for i := range servers {
		servers[i] = ServerHost(valkey, i)
	}
	sentinels := make([]string, SentinelReplicas(valkey))
	for i := range sentinels {
		sentinels[i] = SentinelHost(valkey, i)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "VALKEY_SENTINEL_MASTER=%s\n", SentinelMasterName(valkey))
	fmt.Fprintf(&b, "VALKEY_SENTINEL_QUORUM=%d\n", SentinelQuorum(valkey))
	fmt.Fprintf(&b, "VALKEY_SENTINEL_DOWN_AFTER=%d\n", SentinelDownAfter(valkey))
	fmt.Fprintf(&b, "VALKEY_SENTINEL_PORT=%d\n", SentinelPort)
	fmt.Fprintf(&b, "VALKEY_SERVER_PORT=%d\n", ValkeyPort)
	fmt.Fprintf(&b, "VALKEY_SERVER_SUFFIX=%s\n", valkey.Name+"-headless"+svcSuffix(valkey))
	fmt.Fprintf(&b, "VALKEY_SENTINEL_SUFFIX=%s\n", SentinelHeadlessName(valkey)+svcSuffix(valkey))
	fmt.Fprintf(&b, "VALKEY_PRIMARY_DEFAULT=%s\n", ServerHost(valkey, 0))
	fmt.Fprintf(&b, "VALKEY_SERVER_HOSTS=\"%s\"\n", strings.Join(servers, " "))
	fmt.Fprintf(&b, "VALKEY_SENTINEL_HOSTS=\"%s\"\n", strings.Join(sentinels, " "))
	return b.String()
}

// sentinelScripts are the scripts ConfigMap's keys of a Valkey with
// sentinel, beyond the ones every Valkey has.
var sentinelScripts = []string{"replication.sh", "sentinel.sh", "sentinel_ping.sh"}

// SentinelExporterRules are what _exporter may run on a Sentinel: what the
// metrics exporter reads, and nothing that changes it.
var SentinelExporterRules = []string{
	aclNoCommands, aclInfo, "+ping", "+client|setname",
	"+sentinel|masters", "+sentinel|sentinels", "+sentinel|slaves", "+sentinel|replicas", "+sentinel|ckquorum",
}

// metricsEnabled reports whether the Valkey's pods run a metrics exporter.
func metricsEnabled(valkey *hyperv1.Valkey) bool {
	return valkey.Spec.Prometheus || valkey.Spec.ServiceMonitor
}

// SentinelConfigSecret holds the Sentinels' configuration, but for the
// lines sentinel.sh adds for each pod: sentinel.conf has the settings that
// come before the primary is named, monitor.conf the ones about it, which
// Sentinel only reads after it. The Sentinels take clients' AUTH with
// password, the Valkey's own, and previous too while a rotation is under way
// (as the servers do, until every pod has restarted), and the other
// Sentinels' and HAProxy's as _sentinel, which they log in to the servers as
// too. With metrics, the exporter beside each Sentinel reads it as
// _exporter, with exporterPassword. quorum holds the quorum sentinel.sh
// writes into the monitor line, so that a change to it rolls the Sentinels.
func SentinelConfigSecret(valkey *hyperv1.Valkey, password, previous, sentinelPassword, exporterPassword string) *corev1.Secret {
	var conf strings.Builder
	conf.WriteString("bind * -::*\n")
	conf.WriteString("protected-mode no\n")
	conf.WriteString("dir /data\n")
	if valkey.Spec.TLS {
		fmt.Fprintf(&conf, "port 0\ntls-port %d\n", SentinelPort)
		conf.WriteString("tls-cert-file " + tlsCertsMountPath + "/tls.crt\n")
		conf.WriteString("tls-key-file " + tlsCertsMountPath + "/tls.key\n")
		conf.WriteString("tls-ca-cert-file " + tlsCertsMountPath + "/ca.crt\n")
		conf.WriteString("tls-auth-clients " + TLSAuthClients(valkey) + "\n")
		// The Sentinels' links to the servers and to each other.
		conf.WriteString("tls-replication yes\n")
		conf.WriteString("tls-auto-reload-interval 60\n")
	} else {
		fmt.Fprintf(&conf, "port %d\n", SentinelPort)
	}
	conf.WriteString("sentinel resolve-hostnames yes\n")
	conf.WriteString("sentinel announce-hostnames yes\n")
	fmt.Fprintf(&conf, "sentinel announce-port %d\n", SentinelPort)
	if !valkey.Spec.AnonymousAuth {
		defaultUser := "user default on " + PasswordHash(password)
		if previous != "" && previous != password {
			defaultUser += " " + PasswordHash(previous)
		}
		conf.WriteString(defaultUser + " ~* &* +@all\n")
		conf.WriteString("user " + SentinelUser + " on " + PasswordHash(sentinelPassword) + " ~* &* +@all\n")
		conf.WriteString("sentinel sentinel-user " + SentinelUser + "\n")
		conf.WriteString("sentinel sentinel-pass " + quoteConfValue(sentinelPassword) + "\n")
		if metricsEnabled(valkey) && exporterPassword != "" {
			conf.WriteString("user " + ExporterUser + " on " + PasswordHash(exporterPassword) + " " +
				strings.Join(SentinelExporterRules, " ") + "\n")
		}
	}

	master := SentinelMasterName(valkey)
	var mon strings.Builder
	if !valkey.Spec.AnonymousAuth {
		fmt.Fprintf(&mon, "sentinel auth-user %s %s\n", master, SentinelUser)
		fmt.Fprintf(&mon, "sentinel auth-pass %s %s\n", master, quoteConfValue(sentinelPassword))
	}
	fmt.Fprintf(&mon, "sentinel down-after-milliseconds %s %d\n", master, SentinelDownAfter(valkey))
	fmt.Fprintf(&mon, "sentinel failover-timeout %s %d\n", master, sentinelFailoverTimeout(valkey))
	fmt.Fprintf(&mon, "sentinel parallel-syncs %s 1\n", master)

	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      SentinelName(valkey),
			Namespace: valkey.Namespace,
			Labels:    componentLabels(valkey, ValkeySentinel),
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			"sentinel.conf": []byte(conf.String()),
			"monitor.conf":  []byte(mon.String()),
			"quorum":        []byte(fmt.Sprint(SentinelQuorum(valkey))),
		},
	}
}

// sentinelAuthEnv are the variables the servers' and Sentinels' scripts log in
// to the others with, and the TLS files they use.
func sentinelAuthEnv(valkey *hyperv1.Valkey) []corev1.EnvVar {
	env := []corev1.EnvVar{{Name: "VALKEY_SENTINEL", Value: envYes}}
	if !valkey.Spec.AnonymousAuth {
		env = append(env,
			corev1.EnvVar{Name: "VALKEY_SENTINEL_USER", Value: SentinelUser},
			authSecretEnv(valkey, "VALKEY_SENTINEL_PASSWORD", AuthConfSentinelKey))
	}
	return env
}

func tlsEnv(valkey *hyperv1.Valkey) []corev1.EnvVar {
	if !valkey.Spec.TLS {
		return []corev1.EnvVar{{Name: envTLSEnabled, Value: "no"}}
	}
	return []corev1.EnvVar{
		{Name: envTLSEnabled, Value: envYes},
		{Name: "VALKEY_TLS_CERT_FILE", Value: tlsCertsMountPath + "/tls.crt"},
		{Name: "VALKEY_TLS_KEY_FILE", Value: tlsCertsMountPath + "/tls.key"},
		{Name: "VALKEY_TLS_CA_FILE", Value: tlsCertsMountPath + "/ca.crt"},
	}
}

func tlsVolume(valkey *hyperv1.Valkey) corev1.Volume {
	return corev1.Volume{
		Name:         tlsVolumeName,
		VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: valkey.Name + "-tls"}},
	}
}

func sentinelResources(valkey *hyperv1.Valkey) corev1.ResourceRequirements {
	if s := valkey.Spec.Sentinel; s != nil && s.Resources != nil {
		return *s.Resources.DeepCopy()
	}
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("50m"),
			corev1.ResourceMemory: resource.MustParse("64Mi"),
		},
		Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("128Mi")},
	}
}

func haproxyResources(valkey *hyperv1.Valkey) corev1.ResourceRequirements {
	if h := haproxySpec(valkey); h != nil && h.Resources != nil {
		return *h.Resources.DeepCopy()
	}
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("50m"),
			corev1.ResourceMemory: resource.MustParse("64Mi"),
		},
		Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("256Mi")},
	}
}

// spreadOver is a preferred anti-affinity that spreads the pods selector
// selects over the Kubernetes nodes.
func spreadOver(selector map[string]string) *corev1.Affinity {
	return &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{
		PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{{
			Weight: 1,
			PodAffinityTerm: corev1.PodAffinityTerm{
				LabelSelector: &metav1.LabelSelector{MatchLabels: selector},
				TopologyKey:   corev1.LabelHostname,
			},
		}},
	}}
}

// componentSecurityContext is a container securityContext that passes the
// "restricted" Pod Security Standard, running as uid unless the platform
// assigns users.
func componentSecurityContext(valkey *hyperv1.Valkey, uid *int64) *corev1.SecurityContext {
	sc := &corev1.SecurityContext{
		AllowPrivilegeEscalation: ptr.To(false),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{capabilityAll}},
		Privileged:               ptr.To(false),
		ReadOnlyRootFilesystem:   ptr.To(true),
		RunAsNonRoot:             ptr.To(true),
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		SELinuxOptions:           getSELinuxOptions(valkey),
	}
	if !valkey.Spec.PlatformManagedSecurityContext {
		sc.RunAsUser = uid
		sc.RunAsGroup = uid
	}
	return sc
}

// SentinelStatefulSet runs the Sentinels. configVersion is the
// resourceVersion of SentinelConfigSecret as applied: they read it only when
// they start.
func SentinelStatefulSet(valkey *hyperv1.Valkey, cfg *globalcfg.Config, configVersion string) *appsv1.StatefulSet {
	valkey = valkey.DeepCopy()
	selector := ComponentSelector(valkey, ValkeySentinel)
	env := make([]corev1.EnvVar, 0, 9)
	env = append(env, []corev1.EnvVar{
		{Name: "POD_NAME", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.name"}}},
		{Name: "SENTINEL_ID_SALT", Value: string(valkey.UID)},
	}...)
	env = append(env, sentinelAuthEnv(valkey)...)
	env = append(env, tlsEnv(valkey)...)
	mounts := []corev1.VolumeMount{
		{Name: scriptsVolumeName, MountPath: "/scripts"},
		{Name: "sentinel-conf", MountPath: sentinelConfDir, ReadOnly: true},
		{Name: emptyDirVolumeName, MountPath: "/data", SubPath: "data"},
		{Name: emptyDirVolumeName, MountPath: tmpMountPath, SubPath: "tmp"},
		sentinelStateMount(),
	}
	volumes := []corev1.Volume{
		{Name: scriptsVolumeName, VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: valkey.Name},
			DefaultMode:          ptr.To[int32](0755),
		}}},
		{Name: "sentinel-conf", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: SentinelName(valkey)}}},
		{Name: emptyDirVolumeName, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		sentinelStateVolume(valkey),
	}
	if valkey.Spec.TLS {
		mounts = append(mounts, corev1.VolumeMount{Name: tlsVolumeName, MountPath: tlsCertsMountPath, ReadOnly: true})
		volumes = append(volumes, tlsVolume(valkey))
	}
	probe := func(delay int32) *corev1.Probe {
		return &corev1.Probe{
			InitialDelaySeconds: delay,
			PeriodSeconds:       5,
			TimeoutSeconds:      5,
			FailureThreshold:    5,
			ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{
				Command: []string{"sh", "-c", "/scripts/sentinel_ping.sh 3"},
			}},
		}
	}
	containers := []corev1.Container{{
		Name:            "sentinel",
		Image:           sentinelImage(valkey, cfg),
		ImagePullPolicy: corev1.PullIfNotPresent,
		Command:         []string{"sh", "/scripts/sentinel.sh"},
		Env:             env,
		Ports: []corev1.ContainerPort{{
			Name: SentinelPortName, ContainerPort: SentinelPort, Protocol: corev1.ProtocolTCP,
		}},
		// sentinel.sh waits up to 120s for the primary's name to resolve
		// before the Sentinel listens: the startup probe covers that, so
		// the liveness probe doesn't restart it while it waits.
		StartupProbe: &corev1.Probe{
			PeriodSeconds:    5,
			TimeoutSeconds:   5,
			FailureThreshold: 30,
			ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{
				Command: []string{"sh", "-c", "/scripts/sentinel_ping.sh 3"},
			}},
		},
		LivenessProbe:   probe(15),
		ReadinessProbe:  probe(5),
		Resources:       sentinelResources(valkey),
		SecurityContext: componentSecurityContext(valkey, getRunAsUser(valkey)),
		VolumeMounts:    mounts,
	}}
	if metricsEnabled(valkey) {
		containers = append(containers, sentinelExporter(valkey, cfg))
	}
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      SentinelName(valkey),
			Namespace: valkey.Namespace,
			Labels:    componentLabels(valkey, ValkeySentinel),
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas:            ptr.To(SentinelReplicas(valkey)),
			Selector:            &metav1.LabelSelector{MatchLabels: selector},
			ServiceName:         SentinelHeadlessName(valkey),
			PodManagementPolicy: appsv1.ParallelPodManagement,
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      componentLabels(valkey, ValkeySentinel),
					Annotations: map[string]string{SentinelConfigVersionAnnotation: configVersion},
				},
				Spec: corev1.PodSpec{
					ServiceAccountName:           valkey.Name,
					AutomountServiceAccountToken: ptr.To(false),
					EnableServiceLinks:           ptr.To(false),
					SecurityContext: &corev1.PodSecurityContext{
						RunAsUser:          getRunAsUser(valkey),
						RunAsGroup:         getRunAsGroup(valkey),
						FSGroup:            getFSGroup(valkey),
						SupplementalGroups: getSupplementalGroups(valkey),
					},
					Affinity:         spreadOver(selector),
					Tolerations:      valkey.Spec.Tolerations,
					NodeSelector:     valkey.Spec.NodeSelector,
					ImagePullSecrets: imagePullSecrets(valkey),
					Containers:       containers,
					Volumes:          volumes,
				},
			},
		},
	}
}

// sentinelExporter is the metrics exporter beside a Sentinel: the servers'
// exporter, pointed at the Sentinel's port.
func sentinelExporter(valkey *hyperv1.Valkey, cfg *globalcfg.Config) corev1.Container {
	c := Exporter(valkey, cfg)
	scheme := "redis"
	if valkey.Spec.TLS {
		scheme = "rediss"
	}
	c.Env = slices.DeleteFunc(c.Env, func(e corev1.EnvVar) bool {
		return e.Name == "VALKEY_ADDR" || e.Name == envExporterAddr
	})
	c.Env = append(c.Env, corev1.EnvVar{Name: envExporterAddr, Value: fmt.Sprintf("%s://localhost:%d", scheme, SentinelPort)})
	return c
}

// sentinelStateVolume is the state ConfigMap, which may not exist yet.
func sentinelStateVolume(valkey *hyperv1.Valkey) corev1.Volume {
	return corev1.Volume{Name: "sentinel-state", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
		LocalObjectReference: corev1.LocalObjectReference{Name: SentinelStateName(valkey)},
		Optional:             ptr.To(true),
	}}}
}

func sentinelStateMount() corev1.VolumeMount {
	return corev1.VolumeMount{Name: "sentinel-state", MountPath: sentinelStateDir, ReadOnly: true}
}

// SentinelStateConfigMap records primary, a ServerHost, as the server last
// known to be the primary, for any Replicated Valkey. The operator updates
// it while the Valkey is healthy, before it hibernates and, without
// sentinel, whenever it fails the primary over; replication.sh and
// sentinel.sh read it when they start, and only when no Sentinel names a
// primary (without sentinel, none ever does) and no other server says it is
// the primary.
func SentinelStateConfigMap(valkey *hyperv1.Valkey, primary string) *corev1.ConfigMap {
	labels := Labels(valkey)
	if Sentinel(valkey) {
		labels = componentLabels(valkey, ValkeySentinel)
	}
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      SentinelStateName(valkey),
			Namespace: valkey.Namespace,
			Labels:    labels,
		},
		Data: map[string]string{SentinelStateKey: primary},
	}
}

// ReplicasService is the Service read-only clients connect to: HAProxy
// sends them to a replica in sync, or to the primary while there is none.
func ReplicasService(valkey *hyperv1.Valkey) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ReplicasServiceName(valkey),
			Namespace: valkey.Namespace,
			Labels:    componentLabels(valkey, ValkeyHAProxy),
		},
		Spec: corev1.ServiceSpec{
			Type: corev1.ServiceTypeClusterIP,
			Ports: []corev1.ServicePort{{
				Name:        PortName,
				Port:        ValkeyPort,
				TargetPort:  intstr.FromString(haproxyReplicaPortName),
				Protocol:    corev1.ProtocolTCP,
				AppProtocol: ptr.To(appProtocolTCP),
			}},
			Selector: ComponentSelector(valkey, ValkeyHAProxy),
		},
	}
}

// SentinelMetricsService and HAProxyMetricsService are the headless
// Services Prometheus scrapes the Sentinels' and HAProxy's metrics through.
// They carry the metrics component, as the servers' does, so the Valkey's
// ServiceMonitor selects them too.
func SentinelMetricsService(valkey *hyperv1.Valkey) *corev1.Service {
	return componentMetricsService(valkey, SentinelName(valkey)+"-metrics", ValkeySentinel)
}

// HAProxyMetricsService: see SentinelMetricsService.
func HAProxyMetricsService(valkey *hyperv1.Valkey) *corev1.Service {
	return componentMetricsService(valkey, HAProxyName(valkey)+"-metrics", ValkeyHAProxy)
}

func componentMetricsService(valkey *hyperv1.Valkey, name, component string) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: valkey.Namespace,
			Labels:    componentLabels(valkey, Metrics),
		},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: corev1.ClusterIPNone,
			Ports: []corev1.ServicePort{{
				Name:        metricsPortName,
				Port:        metricsPort,
				TargetPort:  intstr.FromString(metricsPortName),
				Protocol:    corev1.ProtocolTCP,
				AppProtocol: ptr.To(appProtocolHTTP),
			}},
			Selector: ComponentSelector(valkey, component),
		},
	}
}

// SentinelService is the Service Sentinel clients connect to.
func SentinelService(valkey *hyperv1.Valkey) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      SentinelName(valkey),
			Namespace: valkey.Namespace,
			Labels:    componentLabels(valkey, ValkeySentinel),
		},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Ports:    []corev1.ServicePort{sentinelServicePort()},
			Selector: ComponentSelector(valkey, ValkeySentinel),
		},
	}
}

// SentinelHeadlessService gives every Sentinel the DNS name it announces,
// from before it is ready: the others must reach it as it starts.
func SentinelHeadlessService(valkey *hyperv1.Valkey) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      SentinelHeadlessName(valkey),
			Namespace: valkey.Namespace,
			Labels:    componentLabels(valkey, ValkeySentinel),
		},
		Spec: corev1.ServiceSpec{
			Type:                     corev1.ServiceTypeClusterIP,
			ClusterIP:                corev1.ClusterIPNone,
			PublishNotReadyAddresses: true,
			Ports:                    []corev1.ServicePort{sentinelServicePort()},
			Selector:                 ComponentSelector(valkey, ValkeySentinel),
		},
	}
}

func sentinelServicePort() corev1.ServicePort {
	return corev1.ServicePort{
		Name:        SentinelPortName,
		Port:        SentinelPort,
		TargetPort:  intstr.FromString(SentinelPortName),
		Protocol:    corev1.ProtocolTCP,
		AppProtocol: ptr.To(appProtocolTCP),
	}
}

// HAProxyConfigSecret holds haproxy.cfg. HAProxy sends each connection to
// the server whose health check finds it a primary (INFO replication says
// role:master) and that at least a quorum of Sentinels name as the
// primary: right after a failover, the old primary may still say it is
// one. When no Sentinel answers, any server that says it is the primary
// gets the connections. A server marked down has its connections closed,
// so clients reconnect to the new primary rather than write to a replica.
//
// TLS passes through: HAProxy doesn't terminate it, so clients see the
// servers' certificate (which names the Valkey's Service) and the servers
// see the clients' own certificates. Only the health checks speak TLS.
func HAProxyConfigSecret(valkey *hyperv1.Valkey, sentinelPassword string) *corev1.Secret {
	ssl := ""
	if valkey.Spec.TLS {
		ssl = " check-ssl verify required ca-file " + tlsCertsMountPath + "/ca.crt"
	}
	auth := ""
	if !valkey.Spec.AnonymousAuth {
		auth = "  tcp-check send \"AUTH " + SentinelUser + " " + sentinelPassword + "\\r\\n\"\n" +
			"  tcp-check expect string +OK\n"
	}
	var b strings.Builder
	b.WriteString(`global
  log stdout format raw local0 notice
  maxconn 8192

defaults
  mode tcp
  log global
  option tcplog
  option clitcpka
  option srvtcpka
  timeout connect 4s
  # Clients may sit idle on a connection, a subscription above all.
  timeout client 30m
  timeout server 30m
  timeout check 2s

resolvers k8s
  parse-resolv-conf
  resolve_retries 3
  timeout resolve 1s
  timeout retry 1s
  hold other 10s
  hold refused 10s
  hold nx 10s
  hold timeout 10s
  hold valid 10s
  hold obsolete 10s
  accepted_payload_size 8192

frontend health
  mode http
  bind :` + fmt.Sprint(haproxyHealthPort) + `
  timeout client 5s
  monitor-uri /healthz
  acl no_primary nbsrv(primary) lt 1
  monitor fail if no_primary

frontend valkey
  bind :` + fmt.Sprint(ValkeyPort) + `
  default_backend primary

frontend valkey_replicas
  bind :` + fmt.Sprint(HAProxyReplicaPort) + `
  use_backend replicas if { nbsrv(replicas) ge 1 }
  default_backend primary
`)
	if metricsEnabled(valkey) {
		b.WriteString(`
frontend metrics
  mode http
  bind :` + fmt.Sprint(metricsPort) + `
  timeout client 10s
  http-request use-service prometheus-exporter if { path /metrics }
`)
	}
	b.WriteString(`
backend primary
  option tcp-check
  tcp-check connect
`)
	b.WriteString(auth)
	b.WriteString(`  tcp-check send "PING\r\n"
  tcp-check expect string +PONG
  tcp-check send "INFO replication\r\n"
  tcp-check expect string role:master
  tcp-check send "QUIT\r\n"
  tcp-check expect string +OK
  default-server check inter 1s fall 2 rise 1 resolvers k8s init-addr none on-marked-down shutdown-sessions` + ssl + "\n")
	quorum := SentinelQuorum(valkey)
	pods := int(PodCount(valkey))
	for i := range pods {
		fmt.Fprintf(&b, "  use-server S%d if { srv_is_up(S%d) } { nbsrv(named_%d) ge %d }\n", i, i, i, quorum)
	}
	for i := range pods {
		fmt.Fprintf(&b, "  server S%d %s:%d\n", i, ServerHost(valkey, i), ValkeyPort)
	}
	// The replicas that are in sync with their primary. A replica
	// promoted, or cut off from its primary, has its connections closed.
	b.WriteString("\nbackend replicas\n  balance leastconn\n  option tcp-check\n  tcp-check connect\n")
	b.WriteString(auth)
	b.WriteString(`  tcp-check send "INFO replication\r\n"
  tcp-check expect rstring "role:slave[^#]*master_link_status:up"
  tcp-check send "QUIT\r\n"
  tcp-check expect string +OK
  default-server check inter 2s fall 2 rise 2 resolvers k8s init-addr none on-marked-down shutdown-sessions` + ssl + "\n")
	for i := range pods {
		fmt.Fprintf(&b, "  server R%d %s:%d\n", i, ServerHost(valkey, i), ValkeyPort)
	}
	for i := range pods {
		// Each Sentinel that names server i as the primary is up here.
		fmt.Fprintf(&b, "\nbackend named_%d\n  option tcp-check\n  tcp-check connect\n", i)
		b.WriteString(auth)
		fmt.Fprintf(&b, "  tcp-check send \"SENTINEL get-master-addr-by-name %s\\r\\n\"\n", SentinelMasterName(valkey))
		fmt.Fprintf(&b, "  tcp-check expect string %s\n", ServerHost(valkey, i))
		b.WriteString("  tcp-check send \"QUIT\\r\\n\"\n")
		b.WriteString("  default-server check inter 3s fall 1 rise 1 resolvers k8s init-addr none" + ssl + "\n")
		for j := range int(SentinelReplicas(valkey)) {
			fmt.Fprintf(&b, "  server N%d %s:%d\n", j, SentinelHost(valkey, j), SentinelPort)
		}
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      HAProxyName(valkey),
			Namespace: valkey.Namespace,
			Labels:    componentLabels(valkey, ValkeyHAProxy),
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{"haproxy.cfg": []byte(b.String())},
	}
}

// HAProxyDeployment runs HAProxy. configVersion is the resourceVersion of
// HAProxyConfigSecret as applied: HAProxy reads it only when it starts. A
// pod is Ready while it has a primary to send clients to.
func HAProxyDeployment(valkey *hyperv1.Valkey, configVersion string) *appsv1.Deployment {
	valkey = valkey.DeepCopy()
	selector := ComponentSelector(valkey, ValkeyHAProxy)
	mounts := []corev1.VolumeMount{{Name: "haproxy-conf", MountPath: haproxyConfigDir, ReadOnly: true}}
	volumes := []corev1.Volume{{Name: "haproxy-conf", VolumeSource: corev1.VolumeSource{
		Secret: &corev1.SecretVolumeSource{SecretName: HAProxyName(valkey)},
	}}}
	if valkey.Spec.TLS {
		mounts = append(mounts, corev1.VolumeMount{Name: tlsVolumeName, MountPath: tlsCertsMountPath, ReadOnly: true})
		volumes = append(volumes, tlsVolume(valkey))
	}
	ports := []corev1.ContainerPort{
		{Name: PortName, ContainerPort: ValkeyPort, Protocol: corev1.ProtocolTCP},
		{Name: haproxyReplicaPortName, ContainerPort: HAProxyReplicaPort, Protocol: corev1.ProtocolTCP},
		{Name: haproxyHealthPortName, ContainerPort: haproxyHealthPort, Protocol: corev1.ProtocolTCP},
	}
	if metricsEnabled(valkey) {
		ports = append(ports, corev1.ContainerPort{Name: metricsPortName, ContainerPort: metricsPort, Protocol: corev1.ProtocolTCP})
	}
	uid := haproxyUID
	podSC := &corev1.PodSecurityContext{}
	if !valkey.Spec.PlatformManagedSecurityContext {
		// The TLS Secret's files are readable by the pod's fsGroup.
		podSC.FSGroup = ptr.To(uid)
	}
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      HAProxyName(valkey),
			Namespace: valkey.Namespace,
			Labels:    componentLabels(valkey, ValkeyHAProxy),
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(HAProxyReplicas(valkey)),
			Selector: &metav1.LabelSelector{MatchLabels: selector},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      componentLabels(valkey, ValkeyHAProxy),
					Annotations: map[string]string{HAProxyConfigVersionAnnotation: configVersion},
				},
				Spec: corev1.PodSpec{
					AutomountServiceAccountToken: ptr.To(false),
					EnableServiceLinks:           ptr.To(false),
					SecurityContext:              podSC,
					Affinity:                     spreadOver(selector),
					Tolerations:                  valkey.Spec.Tolerations,
					NodeSelector:                 valkey.Spec.NodeSelector,
					ImagePullSecrets:             imagePullSecrets(valkey),
					Containers: []corev1.Container{{
						Name:            "haproxy",
						Image:           haproxyImage(valkey),
						ImagePullPolicy: corev1.PullIfNotPresent,
						Command:         []string{"haproxy", "-db", "-f", haproxyConfigDir + "/haproxy.cfg"},
						Ports:           ports,
						ReadinessProbe: &corev1.Probe{
							PeriodSeconds:    2,
							FailureThreshold: 2,
							ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{
								Path: "/healthz", Port: intstr.FromString(haproxyHealthPortName),
							}},
						},
						LivenessProbe: &corev1.Probe{
							InitialDelaySeconds: 5,
							PeriodSeconds:       10,
							ProbeHandler: corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{
								Port: intstr.FromString(haproxyHealthPortName),
							}},
						},
						Resources:       haproxyResources(valkey),
						SecurityContext: componentSecurityContext(valkey, &uid),
						VolumeMounts:    mounts,
					}},
					Volumes: volumes,
				},
			},
		},
	}
}

// SentinelPodDisruptionBudget lets one Sentinel be evicted at a time.
func SentinelPodDisruptionBudget(valkey *hyperv1.Valkey) *policyv1.PodDisruptionBudget {
	return componentBudget(valkey, SentinelName(valkey), ValkeySentinel)
}

// HAProxyPodDisruptionBudget lets one HAProxy pod be evicted at a time.
func HAProxyPodDisruptionBudget(valkey *hyperv1.Valkey) *policyv1.PodDisruptionBudget {
	return componentBudget(valkey, HAProxyName(valkey), ValkeyHAProxy)
}

func componentBudget(valkey *hyperv1.Valkey, name, component string) *policyv1.PodDisruptionBudget {
	return &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: valkey.Namespace,
			Labels:    componentLabels(valkey, component),
		},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MaxUnavailable: ptr.To(intstr.FromInt32(1)),
			Selector:       &metav1.LabelSelector{MatchLabels: ComponentSelector(valkey, component)},
		},
	}
}
