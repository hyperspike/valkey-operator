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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

// StatefulSetOptions is what the StatefulSet depends on besides the CR.
type StatefulSetOptions struct {
	// Config holds the operator's default images.
	Config *globalcfg.Config
	// Global is set for a member of a global Valkey.
	Global *Global
	// PasswordRevision names the password rotation auth.conf is at, "" before
	// the first one.
	PasswordRevision string
	// ACLFile has the pods start with the ACL file (see ACLFileAnnotation).
	ACLFile bool
}

// StatefulSet runs the Valkey's pods.
func StatefulSet(valkey *hyperv1.Valkey, o StatefulSetOptions) *appsv1.StatefulSet {
	valkey = valkey.DeepCopy() // the object must share nothing with the CR
	tls := "no"
	endpointType := resolveEndpointType(valkey)
	if valkey.Spec.TLS {
		tls = envYes
	}
	image := o.Config.ValkeyImage
	if valkey.Spec.Image != "" {
		image = valkey.Spec.Image
	}
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      valkey.Name,
			Namespace: valkey.Namespace,
			Labels:    Labels(valkey),
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas: func(i int32) *int32 { return &i }(PodCount(valkey)),
			Selector: &metav1.LabelSelector{
				MatchLabels: SelectorLabels(valkey),
			},
			ServiceName:                          valkey.Name + "-headless",
			PodManagementPolicy:                  appsv1.ParallelPodManagement,
			VolumeClaimTemplates:                 VolumeClaimTemplates(valkey),
			PersistentVolumeClaimRetentionPolicy: RetentionPolicy(valkey),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      podLabels(valkey),
					Annotations: podAnnotations(valkey),
				},
				Spec: corev1.PodSpec{
					ServiceAccountName: valkey.Name,
					EnableServiceLinks: func(b bool) *bool { return &b }(false),
					HostNetwork:        false,
					SecurityContext: &corev1.PodSecurityContext{
						RunAsUser:           getRunAsUser(valkey),
						RunAsGroup:          getRunAsGroup(valkey),
						FSGroup:             getFSGroup(valkey),
						FSGroupChangePolicy: getFSGroupChangePolicy(valkey),
						SupplementalGroups:  getSupplementalGroups(valkey),
						Sysctls:             []corev1.Sysctl{},
					},
					AutomountServiceAccountToken:  func(b bool) *bool { return &b }(false),
					TerminationGracePeriodSeconds: ptr.To(terminationGracePeriod(valkey)),
					Affinity:                      podAffinity(valkey),
					TopologySpreadConstraints:     topologySpreadConstraints(valkey),
					Tolerations:                   valkey.Spec.Tolerations,
					NodeSelector:                  valkey.Spec.NodeSelector,
					ImagePullSecrets:              imagePullSecrets(valkey),
					Containers: []corev1.Container{
						{
							Image: image,
							SecurityContext: &corev1.SecurityContext{
								AllowPrivilegeEscalation: func(b bool) *bool { return &b }(false),
								Capabilities: &corev1.Capabilities{
									Drop: []corev1.Capability{
										"ALL",
									},
								},
								Privileged:             func(b bool) *bool { return &b }(false),
								ReadOnlyRootFilesystem: func(b bool) *bool { return &b }(true),
								RunAsNonRoot:           func(b bool) *bool { return &b }(true),
								RunAsUser:              getRunAsUser(valkey),
								RunAsGroup:             getRunAsGroup(valkey),
								SELinuxOptions:         getSELinuxOptions(valkey),
								SeccompProfile: &corev1.SeccompProfile{
									Type: "RuntimeDefault",
								},
							},
							Name:            Valkey,
							ImagePullPolicy: corev1.PullIfNotPresent,
							Command:         Command(valkey, o.Global),
							Env: []corev1.EnvVar{
								{
									Name: "POD_NAME",
									ValueFrom: &corev1.EnvVarSource{
										FieldRef: &corev1.ObjectFieldSelector{
											APIVersion: "v1",
											FieldPath:  "metadata.name",
										},
									},
								},
								PodIPEnv(),
								{
									Name:  "VALKEY_NODES",
									Value: getNodeNames(valkey),
								},
								{
									Name:  "VALKEY_CLUSTER_PREFERRED_ENDPOINT_TYPE",
									Value: endpointType,
								},
								{
									Name:  "VALKEY_AOF_ENABLED",
									Value: envYes,
								},
								{
									Name:  envTLSEnabled,
									Value: tls,
								},
								{
									Name:  "VALKEY_PORT_NUMBER",
									Value: fmt.Sprintf("%d", ValkeyPort),
								},
								{
									Name:  "VALKEY_PRESTOP_FAILOVER_WAIT",
									Value: strconv.FormatInt(preStopFailoverWait(valkey), 10),
								},
							},
							Lifecycle: &corev1.Lifecycle{
								PreStop: &corev1.LifecycleHandler{
									Exec: &corev1.ExecAction{
										Command: []string{"sh", "-c", "/scripts/prestop.sh"},
									},
								},
							},
							Ports: []corev1.ContainerPort{
								{
									Name:          PortName,
									ContainerPort: ValkeyPort,
								},
								{
									Name:          BusPortName,
									ContainerPort: 16379,
								},
							},
							LivenessProbe: &corev1.Probe{
								InitialDelaySeconds: 5,
								PeriodSeconds:       5,
								FailureThreshold:    5,
								TimeoutSeconds:      6,
								SuccessThreshold:    1,
								ProbeHandler: corev1.ProbeHandler{
									Exec: &corev1.ExecAction{
										Command: []string{
											"sh",
											"-c",
											"/scripts/ping_liveness_local.sh 5",
										},
									},
								},
							},
							// TimeoutSeconds covers the slowest probe, the first
							// of a server process: PING, CLUSTER INFO, INFO and
							// CLUSTER NODES at up to 1s each.
							ReadinessProbe: &corev1.Probe{
								InitialDelaySeconds: 5,
								PeriodSeconds:       5,
								FailureThreshold:    5,
								TimeoutSeconds:      5,
								SuccessThreshold:    1,
								ProbeHandler: corev1.ProbeHandler{
									Exec: &corev1.ExecAction{
										Command: []string{
											"sh",
											"-c",
											"/scripts/ping_readiness_local.sh 1",
										},
									},
								},
							},
							Resources: getResourceRequirements(valkey),
							VolumeMounts: []corev1.VolumeMount{
								{
									Name:      scriptsVolumeName,
									MountPath: "/scripts",
								},
								{
									Name:      DataVolumeName,
									MountPath: dataMountPath,
								},
								{
									Name:      emptyDirVolumeName,
									MountPath: "/valkey/etc",
									SubPath:   "app-conf-dir",
								},
								{
									Name:      "valkey-conf",
									MountPath: ValkeyConfPath,
									SubPath:   "valkey.conf",
								},
								{
									Name:      emptyDirVolumeName,
									MountPath: "/valkey/tmp",
									SubPath:   "app-tmp-dir",
								},
								{
									Name:      emptyDirVolumeName,
									MountPath: "/var/logs/valkey",
									SubPath:   "app-logs-dir",
								},
								{
									Name:      emptyDirVolumeName,
									MountPath: tmpMountPath,
									SubPath:   "tmp-dir",
								},
							},
						},
					},
					Volumes: []corev1.Volume{
						{
							Name: scriptsVolumeName,
							VolumeSource: corev1.VolumeSource{
								ConfigMap: &corev1.ConfigMapVolumeSource{
									LocalObjectReference: corev1.LocalObjectReference{
										Name: valkey.Name,
									},
									DefaultMode: func(i int32) *int32 { return &i }(0755),
								},
							},
						},
						{
							Name: "valkey-conf",
							VolumeSource: corev1.VolumeSource{
								ConfigMap: &corev1.ConfigMapVolumeSource{
									LocalObjectReference: corev1.LocalObjectReference{
										Name: valkey.Name,
									},
								},
							},
						},
						{
							Name: emptyDirVolumeName,
							VolumeSource: corev1.VolumeSource{
								EmptyDir: &corev1.EmptyDirVolumeSource{},
							},
						},
					},
				},
			},
		},
	}
	if o.Global != nil {
		// The preStop hook hands a primary's slots to a replica in this
		// member first, so a rollout doesn't move a shard to another region.
		for i := range sts.Spec.Template.Spec.Containers {
			c := &sts.Spec.Template.Spec.Containers[i]
			if c.Name == Valkey {
				c.Env = append(c.Env, corev1.EnvVar{Name: LocalHostSuffixEnv, Value: "." + o.Global.LocalDomain})
				if o.Global.LoadBalancer {
					c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: GlobalLBVolume, MountPath: GlobalLBMountPath, ReadOnly: true})
				}
			}
		}
		if o.Global.LoadBalancer {
			// Optional: the pods start before any Service has an address. Not
			// a subPath mount, so the addresses written later show up.
			sts.Spec.Template.Spec.Volumes = append(sts.Spec.Template.Spec.Volumes, corev1.Volume{
				Name: GlobalLBVolume,
				VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: GlobalLBConfigMapName(valkey)},
					Optional:             ptr.To(true),
				}},
			})
		}
	}
	addModuleVolumes(&sts.Spec.Template.Spec, valkey)
	if valkey.Spec.EmptyDir != nil {
		sts.Spec.Template.Spec.Volumes = append(sts.Spec.Template.Spec.Volumes, corev1.Volume{
			Name:         DataVolumeName,
			VolumeSource: corev1.VolumeSource{EmptyDir: valkey.Spec.EmptyDir.DeepCopy()},
		})
	}
	if valkey.Spec.VolumePermissions {
		sts.Spec.Template.Spec.InitContainers = []corev1.Container{
			{
				Name:            "volume-permissions",
				Image:           image,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Command: []string{
					"/bin/chown",
					"-R",
					"1001:1001",
					dataMountPath,
				},
				Resources: getInitContainerResourceRequirements(),
				SecurityContext: &corev1.SecurityContext{
					RunAsUser: func(i int64) *int64 { return &i }(0),
				},
				VolumeMounts: []corev1.VolumeMount{
					{
						Name:      DataVolumeName,
						MountPath: dataMountPath,
					},
					{
						Name:      emptyDirVolumeName,
						MountPath: tmpMountPath,
						SubPath:   "tmp-dir",
					},
				},
			},
		}
	}
	if valkey.Spec.Restore != nil {
		// After volume-permissions, which makes /data writable.
		sts.Spec.Template.Spec.InitContainers = append(sts.Spec.Template.Spec.InitContainers,
			restoreInitContainer(valkey, o.Config))
	}
	if valkey.Spec.TLS {
		tlsEnv := []corev1.EnvVar{
			{
				Name:  "VALKEY_TLS_AUTH_CLIENTS",
				Value: TLSAuthClients(valkey),
			},
			{
				Name:  "VALKEY_TLS_PORT_NUMBER",
				Value: fmt.Sprintf("%d", ValkeyPort),
			},
			{
				Name:  "VALKEY_TLS_CERT_FILE",
				Value: "/etc/valkey/certs/tls.crt",
			},
			{
				Name:  "VALKEY_TLS_KEY_FILE",
				Value: "/etc/valkey/certs/tls.key",
			},
			{
				Name:  "VALKEY_TLS_CA_FILE",
				Value: "/etc/valkey/certs/ca.crt",
			},
		}
		sts.Spec.Template.Spec.Containers[0].Env = append(sts.Spec.Template.Spec.Containers[0].Env, tlsEnv...)
		sts.Spec.Template.Spec.Containers[0].VolumeMounts = append(sts.Spec.Template.Spec.Containers[0].VolumeMounts, corev1.VolumeMount{
			Name:      tlsVolumeName,
			MountPath: tlsCertsMountPath,
		})
		sts.Spec.Template.Spec.Volumes = append(sts.Spec.Template.Spec.Volumes, corev1.Volume{
			Name: tlsVolumeName,
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{
					SecretName: valkey.Name + "-tls",
				},
			},
		})
	}
	if !valkey.Spec.AnonymousAuth {
		// A rotation's revision restarts the pods on the new auth.conf.
		if o.PasswordRevision != "" {
			if sts.Spec.Template.Annotations == nil {
				sts.Spec.Template.Annotations = map[string]string{}
			}
			sts.Spec.Template.Annotations[PasswordRevisionAnnotation] = o.PasswordRevision
		}
		if o.ACLFile {
			if sts.Spec.Template.Annotations == nil {
				sts.Spec.Template.Annotations = map[string]string{}
			}
			sts.Spec.Template.Annotations[ACLFileAnnotation] = envYes
		}
		sts.Spec.Template.Spec.Volumes = append(sts.Spec.Template.Spec.Volumes, authConfVolume(valkey))
		sts.Spec.Template.Spec.Containers[0].VolumeMounts = append(sts.Spec.Template.Spec.Containers[0].VolumeMounts,
			corev1.VolumeMount{Name: AuthConfVolumeName, MountPath: AuthConfMountPath, ReadOnly: true})
		sts.Spec.Template.Spec.Containers[0].Env = append(sts.Spec.Template.Spec.Containers[0].Env,
			authPasswordEnv(valkey, "REDISCLI_AUTH"),
			authPasswordEnv(valkey, "VALKEY_PASSWORD"))
	}
	if Replicated(valkey) {
		c := &sts.Spec.Template.Spec.Containers[0]
		if Sentinel(valkey) {
			c.Env = append(c.Env, sentinelAuthEnv(valkey)...)
		} else {
			// The scripts' cue that the operator fails the primary over.
			c.Env = append(c.Env, corev1.EnvVar{Name: "VALKEY_FAILOVER", Value: "operator"})
		}
		c.VolumeMounts = append(c.VolumeMounts, sentinelStateMount())
		sts.Spec.Template.Spec.Volumes = append(sts.Spec.Template.Spec.Volumes, sentinelStateVolume(valkey))
	}
	if valkey.Spec.ExternalAccess != nil && valkey.Spec.ExternalAccess.Enabled {
		sts.Spec.Template.Spec.Containers[0].Env = append(sts.Spec.Template.Spec.Containers[0].Env, corev1.EnvVar{
			Name:  "VALKEY_EXTERNAL_ACCESS",
			Value: envYes,
		})
	}
	if valkey.Spec.Prometheus || valkey.Spec.ServiceMonitor {
		sts.Spec.Template.Spec.Containers = append(sts.Spec.Template.Spec.Containers, Exporter(valkey, o.Config))
	}
	return sts
}

// Command is the valkey-server command line. With hostname endpoints (set
// explicitly, or implied by TLS) each node announces its stable per-pod DNS
// name, which kubelet expands from POD_NAME; without it valkey reports "?" as
// the endpoint and clients can't reach the node.
//
// The nodes of a global Valkey's member (global is set) always announce their
// clusterset hostname, which names the member, so that every member's operator
// can tell its own nodes from the others'.
//
// With a password, valkey-server includes it from auth.conf (see auth.go)
// rather than taking it on its command line.
//
// Modules with an image are loaded at the end of it (see moduleOptions).
func Command(valkey *hyperv1.Valkey, global *Global) []string {
	cmd := LegacyCommand(valkey, global)
	if Replicated(valkey) {
		// replication.sh starts the server as the replica of the primary
		// the Sentinels name, or the one there is, or as that primary.
		return append([]string{"sh", "-c", replicationWrapper, ReplicationScript}, cmd...)
	}
	if valkey.Spec.Standalone {
		return cmd
	}
	// start.sh holds a primary coming back from a crash until a replica
	// has taken over. The scripts ConfigMap is mounted as a directory, so a
	// running pod sees it change: should an older operator rewrite it
	// without start.sh, the container starts valkey-server directly.
	if cmd[0] == "sh" {
		cmd[len(cmd)-1] = strings.Replace(cmd[len(cmd)-1], execServer, execStartServer, 1)
		return cmd
	}
	return append([]string{"sh", "-c", startWrapper, StartScript}, cmd...)
}

// ReplicationScript is the scripts ConfigMap's key for replication.sh, which
// the servers of a Valkey with sentinel start through.
const (
	ReplicationScript  = "replication.sh"
	replicationWrapper = `exec sh /scripts/` + ReplicationScript + ` "$@"`
)

// StartScript is the scripts ConfigMap's key for start.sh, which the nodes of
// a cluster run valkey-server through, and StartScriptPath where they find it.
const (
	StartScript     = "start.sh"
	StartScriptPath = "/scripts/" + StartScript
)

const (
	// startWrapper runs its arguments through start.sh when there is one.
	startWrapper = `if [ -r ` + StartScriptPath + ` ]; then exec sh ` + StartScriptPath + ` "$@"; fi; exec "$@"`
	// execServer ends the LoadBalancer member's shell before start.sh, and
	// execStartServer with it.
	execServer      = `exec valkey-server "$@"`
	execStartServer = `if [ -r ` + StartScriptPath + ` ]; then exec sh ` + StartScriptPath + ` valkey-server "$@"; fi; ` + execServer
)

// WithoutStartScript is a Command as operators before start.sh wrote it.
func WithoutStartScript(cmd []string) []string {
	if len(cmd) > 4 && cmd[0] == "sh" && cmd[1] == "-c" && cmd[2] == startWrapper {
		return slices.Clone(cmd[4:])
	}
	out := slices.Clone(cmd)
	if len(out) > 0 {
		out[len(out)-1] = strings.Replace(out[len(out)-1], execStartServer, execServer, 1)
	}
	return out
}

// LegacyCommand is Command without start.sh.
func LegacyCommand(valkey *hyperv1.Valkey, global *Global) []string {
	var cmd []string
	if valkey.Spec.AnonymousAuth {
		cmd = []string{
			"valkey-server",
			ValkeyConfPath,
			"--protected-mode", "no",
		}
	} else {
		cmd = []string{
			"valkey-server",
			ValkeyConfPath,
			"--include", AuthConfPath,
		}
	}
	if global != nil && global.LoadBalancer {
		return globalLBCommand(valkey, global)
	}
	if global != nil {
		cmd = append(cmd, "--cluster-announce-hostname", "$(POD_NAME)."+global.LocalDomain)
	} else {
		if !valkey.Spec.Standalone && resolveEndpointType(valkey) == "hostname" {
			cmd = append(cmd, "--cluster-announce-hostname",
				fmt.Sprintf("$(POD_NAME).%s-headless.%s.svc.%s", valkey.Name, valkey.Namespace, ClusterDomain(valkey)))
		}
		cmd = append(cmd, announceIPOptions(valkey)...)
	}
	return append(cmd, moduleOptions(valkey)...)
}

// PodIPEnvName is the valkey container's variable with its pod's IP.
const PodIPEnvName = "POD_IP"

// PodIPEnv sets PodIPEnvName from the downward API.
func PodIPEnv() corev1.EnvVar {
	return corev1.EnvVar{
		Name: PodIPEnvName,
		ValueFrom: &corev1.EnvVarSource{
			FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "status.podIP"},
		},
	}
}

// announceIPOptions make a node announce its pod IP, as a node peer and as
// a replica. Without them, Valkey takes a peer's or replica's address from
// the source of its connection, which a service mesh sidecar rewrites to
// 127.0.0.6: replicas then show up there in INFO replication, and the preStop
// hook's failover goes nowhere. A global member announces its clusterset
// hostname, or its LoadBalancer IP, instead. The external LoadBalancer
// access sets cluster-announce-ip again at runtime.
func announceIPOptions(valkey *hyperv1.Valkey) []string {
	if Replicated(valkey) {
		// The Sentinels and the operator know every server by its stable
		// name: a pod comes back with a new IP.
		return []string{replicaAnnounceIPFlag, "$(POD_NAME)." + valkey.Name + "-headless" + svcSuffix(valkey)}
	}
	if valkey.Spec.Standalone {
		return []string{replicaAnnounceIPFlag, podIPRef}
	}
	return []string{clusterAnnounceIPFlag, podIPRef, replicaAnnounceIPFlag, podIPRef}
}

const (
	clusterAnnounceIPFlag = "--cluster-announce-ip"
	replicaAnnounceIPFlag = "--replica-announce-ip"
	// podIPRef is PodIPEnvName as the kubelet expands it in a command.
	podIPRef = "$(" + PodIPEnvName + ")"
)

// WithoutAnnounceIP is a command line without announceIPOptions, as
// operators before them wrote it.
func WithoutAnnounceIP(cmd []string) []string {
	out := make([]string, 0, len(cmd))
	for i := 0; i < len(cmd); i++ {
		if (cmd[i] == clusterAnnounceIPFlag || cmd[i] == replicaAnnounceIPFlag) && i+1 < len(cmd) && cmd[i+1] == podIPRef {
			i++
			continue
		}
		out = append(out, cmd[i])
	}
	return out
}

// globalLBCommand is the command of a member on network LoadBalancer: a
// shell that reads the pod's LoadBalancer IP from the ConfigMap the operator
// writes (absent until its Service has an address) and announces it from the
// start, so that a restarted node never gossips its pod IP, which the other
// members can't reach. The password comes from auth.conf, as for every other
// Valkey.
func globalLBCommand(valkey *hyperv1.Valkey, global *Global) []string {
	auth := `--protected-mode no`
	if !valkey.Spec.AnonymousAuth {
		auth = `--include ` + AuthConfPath
	}
	var modules strings.Builder
	for _, opt := range moduleOptions(valkey) {
		modules.WriteString(" " + shellQuote(opt))
	}
	script := `ip=""; f="` + GlobalLBMountPath + `/$POD_NAME"; if [ -r "$f" ]; then read -r ip < "$f" || true; fi; ` +
		`set -- ` + ValkeyConfPath + ` ` + auth + ` --cluster-announce-hostname "$POD_NAME.` + global.LocalDomain + `"` +
		modules.String() + `; ` +
		`if [ -n "$ip" ]; then set -- "$@" --cluster-announce-ip "$ip" --replica-announce-ip "$ip"; fi; ` +
		`exec valkey-server "$@"`
	return []string{"sh", "-c", script}
}

// LocalHostSuffixEnv tells a global member's pods the domain of their own
// member, and GlobalLBVolume mounts its load balancer addresses.
const (
	LocalHostSuffixEnv = "VALKEY_LOCAL_HOST_SUFFIX"
	GlobalLBVolume     = "global-lb"
)

// UserConfigHashAnnotation records a hash of the user-supplied parts of
// valkey.conf (modules without an image, and extraConfig) on the pod
// template. valkey.conf is mounted with subPath, so running pods never see a
// ConfigMap change; a new hash rolls the pods instead. Modules with an image
// are not hashed: they are in the pod template already, as image volumes and
// on the command line.
const UserConfigHashAnnotation = "hyperspike.io/user-config-hash"

// UserConfigShapeAnnotation records on the StatefulSet what its pods were
// made from, or given since: the hash of the same parts without the lines of
// the live directives (see LiveDirectives), a slash, and the live directives
// set. The operator applies those with CONFIG SET, so while the hash stays
// the same and no directive goes away, the controller keeps the pod
// template's UserConfigHashAnnotation, and restarts nothing. It is not on the
// pod template, where adding it would have restarted the pods of every Valkey
// once.
const UserConfigShapeAnnotation = "hyperspike.io/user-config-shape"

// podAnnotations returns the StatefulSet pod template annotations. The config
// hash is only set when valkey.conf loads modules or extraConfig is used, so
// clusters that do neither keep an unchanged pod template across operator
// upgrades.
func podAnnotations(valkey *hyperv1.Valkey) map[string]string {
	a := annotations(valkey)
	if pm := valkey.Spec.PodMetadata; pm != nil && (len(pm.Labels) > 0 || len(pm.Annotations) > 0) {
		a = MergeLabels(a, userPodAnnotations(pm.Annotations))
		a[PodMetadataHashAnnotation] = podMetadataHash(pm)
	}
	h := userConfigHash(valkey)
	if h == "" {
		return a
	}
	if a == nil {
		a = map[string]string{}
	}
	a[UserConfigHashAnnotation] = h
	return a
}

// PodMetadataHashAnnotation records a hash of spec.podMetadata on the pod
// template. Labels and annotations copied from the Valkey restart no pod, but
// podMetadata's are read when a pod is created (a mesh injects its sidecar,
// or enrols the pod), so a new hash rolls the pods.
const PodMetadataHashAnnotation = "hyperspike.io/pod-metadata-hash"

// operatorAnnotationPrefix marks the annotations the operator owns on its
// pods, such as PasswordRevisionAnnotation and PodMetadataHashAnnotation.
const operatorAnnotationPrefix = "hyperspike.io/"

// userPodAnnotations are a podMetadata's annotations without the ones the
// operator owns, which it reads back from its pods: a podMetadata can't set
// them, as it can't set the selector labels.
func userPodAnnotations(a map[string]string) map[string]string {
	out := make(map[string]string, len(a))
	for k, v := range a {
		if !strings.HasPrefix(k, operatorAnnotationPrefix) {
			out[k] = v
		}
	}
	return out
}

func podMetadataHash(pm *hyperv1.PodMetadata) string {
	var b strings.Builder
	for _, m := range []map[string]string{pm.Labels, pm.Annotations} {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			b.WriteString(k + "\x00" + m[k] + "\x00")
		}
		b.WriteString("\x01")
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:8])
}

// podLabels are the pod template's labels: the Valkey's, with podMetadata's
// laid over them, and the operator's own over both.
func podLabels(valkey *hyperv1.Valkey) map[string]string {
	pm := valkey.Spec.PodMetadata
	if pm == nil || len(pm.Labels) == 0 {
		return Labels(valkey)
	}
	return MergeLabels(MergeLabels(Labels(valkey), pm.Labels), SelectorLabels(valkey))
}

// NoUserConfigShape is the shape of a Valkey whose valkey.conf loads no
// modules and whose extraConfig is empty.
var NoUserConfigShape = UserConfigShape(&hyperv1.Valkey{})

// UserConfigShape is the value of UserConfigShapeAnnotation.
func UserConfigShape(valkey *hyperv1.Valkey) string {
	settings := LiveSettings(valkey.Spec.ExtraConfig)
	live := make([]string, len(settings))
	for i, s := range settings {
		live[i] = s.Directive
	}
	slices.Sort(live)
	return hashUserConfig(valkey, withoutLiveLines(valkey.Spec.ExtraConfig)) + "/" + strings.Join(live, ",")
}

// CompareUserConfigShape compares the shape recorded on a StatefulSet with
// the Valkey's. same reports that they differ at most in live directives that
// were added, which need no restart. removed reports that a live directive
// is gone: the nodes run the value it had until they restart, as they can't
// be told to go back to a default.
func CompareUserConfigShape(recorded string, valkey *hyperv1.Valkey) (same, removed bool) {
	rest, names, ok := strings.Cut(recorded, "/")
	if !ok {
		// From an operator that hashed the names of the live directives along
		// with the rest, and restarted the pods when one was added.
		return recorded == hashUserConfig(valkey, withoutLiveValues(valkey.Spec.ExtraConfig)), false
	}
	nowRest, nowNames, _ := strings.Cut(UserConfigShape(valkey), "/")
	now := strings.Split(nowNames, ",")
	for _, d := range strings.Split(names, ",") {
		if d != "" && !slices.Contains(now, d) {
			return false, true
		}
	}
	return rest == nowRest, false
}

// AddLiveDirectives returns the recorded shape with the live directives of
// the Valkey added to those it lists. One from before shapes listed them is
// replaced if it matches the Valkey, and can't be added to otherwise.
func AddLiveDirectives(recorded string, valkey *hyperv1.Valkey) string {
	now := UserConfigShape(valkey)
	rest, names, ok := strings.Cut(recorded, "/")
	if !ok {
		if same, _ := CompareUserConfigShape(recorded, valkey); same {
			return now
		}
		return recorded
	}
	_, nowNames, _ := strings.Cut(now, "/")
	live := slices.DeleteFunc(strings.Split(names+","+nowNames, ","), func(d string) bool { return d == "" })
	slices.Sort(live)
	return rest + "/" + strings.Join(slices.Compact(live), ",")
}

// restartHashPrefix tells a RestartConfigHash from the hash of a spec.
const restartHashPrefix = "restart-"

// RestartConfigHash is the UserConfigHashAnnotation that restarts pods made
// with the hash was: restart-<count>-<desired>, where desired is the hash of
// the spec. That hash alone may not restart them: a live directive added
// without a restart left the hash as it was, and removing it brings the spec
// back to that same hash. The count goes up each time, so no value comes back.
func RestartConfigHash(was, desired string) string {
	count := 0
	if rest, ok := strings.CutPrefix(was, restartHashPrefix); ok {
		n, _, _ := strings.Cut(rest, "-")
		count, _ = strconv.Atoi(n)
	}
	return restartHashPrefix + strconv.Itoa(count+1) + "-" + desired
}

// IsRestartConfigHash reports whether hash is a RestartConfigHash.
func IsRestartConfigHash(hash string) bool {
	return strings.HasPrefix(hash, restartHashPrefix)
}

// userConfigHash is the value of UserConfigHashAnnotation, or "" when
// valkey.conf loads no modules and extraConfig is empty.
func userConfigHash(valkey *hyperv1.Valkey) string {
	if !confModules(valkey) && valkey.Spec.ExtraConfig == "" {
		return ""
	}
	return hashUserConfig(valkey, valkey.Spec.ExtraConfig)
}

func hashUserConfig(valkey *hyperv1.Valkey, extra string) string {
	var b strings.Builder
	for _, m := range valkey.Spec.Modules {
		if m.Image == nil {
			b.WriteString("module\x00" + m.Path + "\x00" + strings.Join(m.Args, "\x00") + "\x00")
		}
	}
	b.WriteString("extra\x00" + extra)
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:8])
}

func getNodeNames(valkey *hyperv1.Valkey) string {
	var nodes []string
	for i := 0; i < int(PodCount(valkey)); i++ {
		nodes = append(nodes, PodName(valkey, i)+"."+valkey.Name+"-headless")
	}
	return strings.Join(nodes, " ")
}

// defaultTerminationGracePeriod covers a preStop failover plus a shutdown save.
const defaultTerminationGracePeriod int64 = 60

// terminationGracePeriod is spec.terminationGracePeriodSeconds, or 60s.
func terminationGracePeriod(valkey *hyperv1.Valkey) int64 {
	if p := valkey.Spec.TerminationGracePeriodSeconds; p != nil && *p > 0 {
		return *p
	}
	return defaultTerminationGracePeriod
}

// preStopFailoverWait is how long the preStop hook waits for a primary's
// failover: half the grace period, so a save (the hook's or the shutdown's)
// keeps the rest, and at most 30s.
func preStopFailoverWait(valkey *hyperv1.Valkey) int64 {
	return max(1, min(30, terminationGracePeriod(valkey)/2))
}

// podAffinity is spec.affinity, or by default a preferred anti-affinity that
// spreads the pods over nodes.
func podAffinity(valkey *hyperv1.Valkey) *corev1.Affinity {
	if valkey.Spec.Affinity != nil {
		return valkey.Spec.Affinity.DeepCopy()
	}
	return &corev1.Affinity{
		PodAntiAffinity: &corev1.PodAntiAffinity{
			PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{
				{
					Weight: 1,
					PodAffinityTerm: corev1.PodAffinityTerm{
						LabelSelector: &metav1.LabelSelector{
							MatchLabels: SelectorLabels(valkey),
						},
						TopologyKey: corev1.LabelHostname,
					},
				},
			},
		},
	}
}

// imagePullSecrets is spec.imagePullSecrets with each name once: the list is
// keyed by name, and server-side apply refuses one that repeats a key.
func imagePullSecrets(valkey *hyperv1.Valkey) []corev1.LocalObjectReference {
	var out []corev1.LocalObjectReference
	for _, s := range valkey.Spec.ImagePullSecrets {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// topologySpreadConstraints is spec.topologySpreadConstraints, with the
// cluster's pods as the selector of any constraint that names none.
func topologySpreadConstraints(valkey *hyperv1.Valkey) []corev1.TopologySpreadConstraint {
	if len(valkey.Spec.TopologySpreadConstraints) == 0 {
		return nil
	}
	out := make([]corev1.TopologySpreadConstraint, 0, len(valkey.Spec.TopologySpreadConstraints))
	for _, c := range valkey.Spec.TopologySpreadConstraints {
		c = *c.DeepCopy()
		if c.LabelSelector == nil {
			c.LabelSelector = &metav1.LabelSelector{MatchLabels: SelectorLabels(valkey)}
		}
		out = append(out, c)
	}
	return out
}
