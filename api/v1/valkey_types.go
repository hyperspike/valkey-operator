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

package v1

import (
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// EDIT THIS FILE!  THIS IS SCAFFOLDING FOR YOU TO OWN!
// NOTE: json tags are required.  Any new fields you add must have json tags for the fields to be serialized.

// ValkeySpec defines the desired state of Valkey
// +kubebuilder:validation:XValidation:rule="!has(self.persistence) || !has(self.extraConfig) || !self.extraConfig.matches('(?im)^[ \\t]*(save|appendonly|appendfsync)[ \\t]')",message="extraConfig must not set save, appendonly or appendfsync when persistence is set"
// +kubebuilder:validation:XValidation:rule="!has(self.storage) || !has(self.emptyDir)",message="storage and emptyDir are mutually exclusive"
// +kubebuilder:validation:XValidation:rule="!has(self.emptyDir) || !has(self.persistentVolumeClaimRetentionPolicy)",message="persistentVolumeClaimRetentionPolicy does not apply with emptyDir"
// +kubebuilder:validation:XValidation:rule="has(self.emptyDir) == has(oldSelf.emptyDir)",message="emptyDir cannot be added or removed after creation: the StatefulSet's volumes are immutable"
// +kubebuilder:validation:XValidation:rule="!has(self.standalone) || !self.standalone || has(self.sentinel) || ((has(self.replicas) && self.replicas > 0) == (has(oldSelf.replicas) && oldSelf.replicas > 0))",message="a standalone Valkey cannot go between 0 replicas and some after creation: replicas change how its servers start"
// +kubebuilder:validation:XValidation:rule="!has(self.standalone) || !self.standalone || has(self.sentinel) || !has(self.replicas) || self.replicas == 0 || !has(self.externalAccess) || !has(self.externalAccess.enabled) || !self.externalAccess.enabled",message="externalAccess does not apply to a standalone Valkey with replicas yet: clients reach the primary through the Valkey's Service"
// +kubebuilder:validation:XValidation:rule="!has(self.standalone) || !self.standalone || has(self.sentinel) || !has(self.replicas) || self.replicas == 0 || !has(self.workloadModel) || self.workloadModel != 'PerNode'",message="workloadModel PerNode does not apply to a standalone Valkey with replicas yet"
// +kubebuilder:validation:XValidation:rule="!has(self.sentinel) || (has(self.standalone) && self.standalone)",message="sentinel needs standalone: true"
// +kubebuilder:validation:XValidation:rule="has(self.sentinel) == has(oldSelf.sentinel)",message="sentinel cannot be added or removed after creation"
// +kubebuilder:validation:XValidation:rule="!has(self.sentinel) || !has(self.externalAccess) || !has(self.externalAccess.enabled) || !self.externalAccess.enabled",message="externalAccess does not apply with sentinel yet: clients reach the primary through the Valkey's Service"
// +kubebuilder:validation:XValidation:rule="!has(self.sentinel) || !has(self.workloadModel) || self.workloadModel != 'PerNode'",message="workloadModel PerNode does not apply with sentinel yet"
// +kubebuilder:validation:XValidation:rule="!has(self.sentinel) || !has(self.tlsClientAuth) || self.tlsClientAuth.mode != 'Required'",message="tlsClientAuth mode Required does not work with sentinel yet: HAProxy's health checks present no client certificate; use Optional"
// +kubebuilder:validation:XValidation:rule="(has(self.standalone) && self.standalone) == (has(oldSelf.standalone) && oldSelf.standalone)",message="standalone cannot be changed after creation"
// +kubebuilder:validation:XValidation:rule="!has(self.issuerRef) || !has(self.certIssuer)",message="issuerRef replaces certIssuer: set only one of them"
// +kubebuilder:validation:XValidation:rule="has(self.global) == has(oldSelf.global)",message="global cannot be added or removed after creation"
// +kubebuilder:validation:XValidation:rule="!has(self.global) || !has(self.standalone) || !self.standalone",message="global does not apply to a standalone server"
// +kubebuilder:validation:XValidation:rule="!has(self.tlsClientAuth) || (has(self.tls) && self.tls)",message="tlsClientAuth needs tls: true"
// +kubebuilder:validation:XValidation:rule="has(self.restore) == has(oldSelf.restore) && (!has(self.restore) || self.restore == oldSelf.restore)",message="restore can only be set when the Valkey is created, and not changed or removed"
// +kubebuilder:validation:XValidation:rule="!has(self.restore) || !has(self.global)",message="restore does not apply to a member of a global Valkey, which syncs from the others"
// +kubebuilder:validation:XValidation:rule="!has(self.tlsClientAuth) || !has(self.global)",message="tlsClientAuth does not apply to a member of a global Valkey"
// +kubebuilder:validation:XValidation:rule="!has(self.tlsClientAuth) || self.tlsClientAuth.mode != 'Required' || !has(self.externalAccess) || !has(self.externalAccess.enabled) || !self.externalAccess.enabled || self.externalAccess.type != 'Proxy'",message="tlsClientAuth mode Required does not work behind the external access proxy, which presents no client certificate; use Optional"
// +kubebuilder:validation:XValidation:rule="(has(self.workloadModel) ? self.workloadModel : 'StatefulSet') == (has(oldSelf.workloadModel) ? oldSelf.workloadModel : 'StatefulSet')",message="workloadModel cannot be changed after creation yet"
// +kubebuilder:validation:XValidation:rule="!has(self.global) || !has(self.workloadModel) || self.workloadModel != 'PerNode'",message="workloadModel PerNode does not apply to a member of a global Valkey yet"
type ValkeySpec struct {
	// Image to use
	// +optional
	Image string `json:"image,omitempty"`

	// Exporter Image to use
	// +optional
	ExporterImage string `json:"exporterImage,omitempty"`

	// ExporterResources are the resource requests and limits of the metrics
	// exporter container. Defaults to 50m CPU and 64Mi memory requested,
	// 100m and 128Mi limit.
	// +optional
	ExporterResources *corev1.ResourceRequirements `json:"exporterResources,omitempty"`

	// Number of shards. Each node is a primary
	// +kubebuilder:default:=3
	// +optional
	Shards int32 `json:"nodes,omitempty"`

	// Number of replicas for each node.
	//
	// Note: This field currently creates extra primary nodes.
	// Follow  https://github.com/hyperspike/valkey-operator/issues/186 for details
	//
	// With standalone, it is the number of replicas of the one primary,
	// which the operator fails over (or, with sentinel, the Sentinels do).
	//
	// +kubebuilder:default:=0
	// +optional
	Replicas int32 `json:"replicas,omitempty"`

	// Standalone runs a single Valkey server with cluster mode disabled
	// (cluster-enabled no) instead of a Valkey Cluster. The operator deploys
	// one pod and skips the cluster bootstrap (CLUSTER MEET, slot assignment,
	// rebalancing and cluster-announce-ip). nodes is ignored (it still shows
	// in kubectl get, as it defaults to 3). It cannot be changed after
	// creation.
	//
	// With replicas, the server runs as one primary and replicas replicas
	// of it, and the operator fails it over: it promotes the most
	// up-to-date replica when the primary is lost, and hands the primary
	// over to a replica in sync before its pod is replaced or deleted. The
	// Valkey's Service reaches the primary, and <name>-replicas the
	// replicas. Whether a standalone Valkey has replicas at all can only
	// be chosen at creation; how many can be changed.
	// +kubebuilder:default:=false
	// +optional
	Standalone bool `json:"standalone,omitempty"`

	// Sentinel runs a standalone primary with replicas replicas, Valkey
	// Sentinel to fail it over, and HAProxy in front of it, for clients
	// that don't speak the cluster protocol. The Valkey's Service then
	// reaches HAProxy, which sends every connection to the current
	// primary, and <name>-sentinel serves the Sentinel protocol on port
	// 26379. It needs standalone: true, and can only be set at creation.
	// +optional
	Sentinel *SentinelSpec `json:"sentinel,omitempty"`

	// Turn on an init container to set permissions on the persistent volume.
	// The init container runs as root, so it can't run under the "restricted"
	// Pod Security Standard. Most volumes don't need it: the pods set fsGroup,
	// which makes the volume writable for the valkey user.
	// +kubebuilder:default:=false
	// +optional
	VolumePermissions bool `json:"volumePermissions,omitempty"`

	// TLS Support
	// +kubebuilder:default:=false
	// +optional
	TLS bool `json:"tls,omitempty"`
	// IssuerRef is the cert-manager issuer that signs the server
	// certificate, in the same form as a cert-manager Certificate's
	// issuerRef. It replaces certIssuer and certIssuerType; set one or the
	// other.
	// +optional
	IssuerRef *IssuerRef `json:"issuerRef,omitempty"`
	// TLSClientAuth asks clients for a certificate signed by the server
	// certificate's CA (mutual TLS). Changing it rolls the pods.
	// +optional
	TLSClientAuth *TLSClientAuthSpec `json:"tlsClientAuth,omitempty"`
	// Certificate Issuer.
	//
	// Deprecated: use issuerRef.
	// +optional
	CertIssuer string `json:"certIssuer,omitempty"`
	// Certificate Issuer Type. Ignored when issuerRef is set.
	//
	// Deprecated: use issuerRef.kind.
	// +kubebuilder:default:="ClusterIssuer"
	// +kubebuilder:validation:Enum=ClusterIssuer;Issuer
	// +optional
	CertIssuerType string `json:"certIssuerType,omitempty"`

	// Enable prometheus
	// +kubebuilder:default:=false
	// +optional
	Prometheus bool `json:"prometheus,omitempty"`
	// Extra prometheus labels for operator targeting
	// +optional
	PrometheusLabels map[string]string `json:"prometheusLabels,omitempty"`

	// ServiceMonitor Enabled. The service monitor is a custom resource which tells
	// other Prometheus components how to scrape metrics from the valkey cluster
	// +kubebuilder:default:=false
	// +optional
	ServiceMonitor bool `json:"serviceMonitor,omitempty"`

	// Cluster Domain - used for DNS
	// +kubebuilder:default:=cluster.local
	// +optional
	ClusterDomain string `json:"clusterDomain,omitempty"`

	// Persistent volume claim. The kind and metadata can be omitted, but the spec
	// is necessary.
	// +optional
	Storage *corev1.PersistentVolumeClaim `json:"storage,omitempty"`

	// EmptyDir keeps the data directory in an emptyDir volume instead of a
	// PersistentVolumeClaim, for caches that need no persistent storage. The
	// data survives a container restart but not the pod being deleted or
	// rescheduled: a rolling update empties every node, unless replicas
	// take over its slots first. A standalone server has no replica, so with
	// emptyDir every pod template change (image, resources, config) loses all
	// of its data. Pair it with persistence mode none.
	//
	// The volume counts toward the pod's ephemeral-storage limit, or its
	// memory limit with medium Memory, so size the resources to match.
	// Mutually exclusive with storage, and can only be set at creation.
	// +optional
	EmptyDir *corev1.EmptyDirVolumeSource `json:"emptyDir,omitempty"`

	// PersistentVolumeClaimRetentionPolicy controls whether the data volumes
	// are deleted when the Valkey is deleted (whenDeleted) or when the
	// cluster scales down (whenScaled). Both default to Retain, which keeps
	// them. Changing it does not restart the pods.
	// +optional
	PersistentVolumeClaimRetentionPolicy *PVCRetentionPolicy `json:"persistentVolumeClaimRetentionPolicy,omitempty"`

	// Persistence configures RDB snapshots and the append-only file. When it
	// is unset the operator leaves persistence alone: RDB snapshots with the
	// default save rules, unless extraConfig says otherwise.
	// +optional
	Persistence *PersistenceSpec `json:"persistence,omitempty"`

	// Resources requirements and limits for the Valkey Server container
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// External access configuration
	// +optional
	ExternalAccess *ExternalAccess `json:"externalAccess,omitempty"`

	// NetworkPolicy has the operator write an ingress policy for the Valkey
	// pods, so only the traffic the cluster needs gets through: the Valkey's
	// own pods (cluster bus, replication, surge and proxy pods), the operator,
	// clients, and Prometheus on the exporter port.
	// +optional
	NetworkPolicy *NetworkPolicySpec `json:"networkPolicy,omitempty"`

	// PodMetadata are labels and annotations for the Valkey pods only, not
	// the Valkey's other objects, which the Valkey's own labels go to. Use it
	// for settings a service mesh or other admission webhook reads from a
	// pod, such as sidecar.istio.io/inject or istio.io/dataplane-mode. They
	// can't override the labels the operator selects its pods by, and
	// annotations under hyperspike.io/, which the operator owns, are dropped.
	// Changing
	// them restarts the pods, one at a time, as the pod's mesh settings are
	// only read when it is created.
	// +optional
	PodMetadata *PodMetadata `json:"podMetadata,omitempty"`

	// Anonymous Auth.
	//
	// If true, clients can login without providing a password. If
	// false, the the operator will configure the valkey server to use a password. It
	// will either create a Secret holding the password or, if ServicePassword is set,
	// use an existing secret.
	//
	// +kubebuilder:default:=false
	// +optional
	AnonymousAuth bool `json:"anonymousAuth,omitempty"`

	// Service Password is a SecretKeySelector that points to a data key in a Secret. Look for
	// SecretKeySelector in [Kubernetes Pod Documentation] for details
	//
	// This field is optional. If ServicePassword is not set and
	// [ValkeySpec.AnonymousAuth] is false, then the operator will create a secret
	// in with the same name and  namespace as the custom resource, with a "password" data key
	// and a random 16-character password value.
	//
	// https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/#environment-variables
	// +optional
	ServicePassword *corev1.SecretKeySelector `json:"servicePassword,omitempty"`

	// Tolerations
	// +optional
	// +listType=atomic
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`

	// Node Selector
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`

	// Affinity replaces the operator's default pod affinity, a preferred
	// anti-affinity that spreads the pods over nodes. Changing it rolls the
	// pods.
	// +optional
	Affinity *corev1.Affinity `json:"affinity,omitempty"`

	// TopologySpreadConstraints spread the pods over topology domains,
	// e.g. topology.kubernetes.io/zone. A constraint without a labelSelector
	// selects this cluster's pods. They apply on top of the affinity.
	// Changing them rolls the pods.
	//
	// Wherever the pods land, the operator pairs each replica with a primary
	// on another node, in another zone when it can.
	// +optional
	// +listType=map
	// +listMapKey=topologyKey
	// +listMapKey=whenUnsatisfiable
	TopologySpreadConstraints []corev1.TopologySpreadConstraint `json:"topologySpreadConstraints,omitempty"`

	// Rollout configures how pod template changes are rolled out.
	// +optional
	Rollout *RolloutSpec `json:"rollout,omitempty"`

	// WorkloadModel is how the nodes are run. StatefulSet, the default, runs
	// them all in one StatefulSet named after the Valkey. PerNode runs each
	// node in a StatefulSet of its own, <name>-<i>, whose pod is
	// <name>-<i>-0, on a volume claim the operator creates,
	// valkey-data-<name>-<i>. It can only be set at creation for now, and
	// not on a member of a global Valkey.
	// +optional
	WorkloadModel WorkloadModel `json:"workloadModel,omitempty"`

	// TakeoverPolicy says who decides to promote a replica with CLUSTER
	// FAILOVER TAKEOVER, which needs no vote, when its primary's pod came
	// back without its data (a lost volume, an emptyDir) and Valkey's own
	// election did not replace it. Automatic promotes the replica with the
	// most data straight away. Manual waits for a person: the Valkey is
	// Degraded with reason AwaitingManualTakeover, naming the vanished
	// primaries, and the operator promotes a replica of each one the
	// annotation hyperspike.io/approve-takeover lists by node ID
	// (comma-separated). The shard's slots are unserved until then.
	//
	// Unset, it is Automatic for a cache (persistence mode none, or
	// emptyDir), whose data a restart loses anyway, and Manual otherwise.
	// +optional
	TakeoverPolicy TakeoverPolicy `json:"takeoverPolicy,omitempty"`

	// PrimaryPlacement says whether the operator spreads the shards'
	// primaries over the Kubernetes nodes and zones. Spread, the default,
	// promotes a synced replica with CLUSTER FAILOVER, one shard at a time,
	// while two primaries share a node (or a zone, when the nodes'
	// topology.kubernetes.io/zone labels are known) and a replica elsewhere
	// would spread them better. Each one pauses the shard's writes for about
	// a second. Any leaves the primaries wherever failovers put them.
	// Neither applies to a member of a global Valkey.
	// +optional
	PrimaryPlacement PrimaryPlacement `json:"primaryPlacement,omitempty"`

	// Global makes this Valkey a member of the ValkeyGlobal with the same
	// name: one Valkey Cluster spanning several Kubernetes clusters. Its
	// nodes, tls, servicePassword and anonymousAuth must match the
	// ValkeyGlobal's, or the operator holds the reconcile. The home member
	// runs the primaries; any other member runs only replicas, nodes *
	// (replicas+1) of them, pod i replicating shard i % nodes. Every node
	// must run Valkey 9 or later. Surge rollouts are off. It can only be set
	// at creation.
	// +optional
	Global *GlobalMembership `json:"global,omitempty"`

	// TerminationGracePeriodSeconds is how long a pod gets to stop. A
	// primary first hands its slots to an in-sync replica (its preStop hook
	// waits up to half of this, at most 30s), then Valkey saves and exits.
	// Defaults to 60. Changing it rolls the pods.
	// +kubebuilder:validation:Minimum=1
	// +optional
	TerminationGracePeriodSeconds *int64 `json:"terminationGracePeriodSeconds,omitempty"`

	// Image Pull Secrets
	// +optional
	// +listType=atomic
	ImagePullSecrets []corev1.LocalObjectReference `json:"imagePullSecrets,omitempty"`

	// Modules to load at startup via loadmodule directive.
	// +optional
	// +listType=atomic
	Modules []ModuleConfig `json:"modules,omitempty"`

	// ExtraConfig is appended verbatim to the end of valkey.conf.
	// Use for arbitrary directives like maxmemory, maxmemory-policy or
	// appendonly. Single-value directives override the defaults. Multi-value
	// directives such as save are added to the default rules instead of
	// replacing them: start with `save ""` to clear the defaults first.
	// Changing this field rolls the pods, except for adding a directive that
	// can be set at runtime, or giving it a new value (maxmemory,
	// maxmemory-policy, timeout and others listed in docs/configuration.md),
	// which the operator applies with CONFIG SET. Removing one rolls the pods.
	//
	// The operator relies on dir, port, cluster-enabled and the tls-* settings.
	// Overriding them can break the cluster.
	// +optional
	ExtraConfig string `json:"extraConfig,omitempty"`

	// Restore loads a ValkeyBackup into the new Valkey: each shard's RDB file
	// is downloaded into its first pod's empty data directory before the
	// server starts, and that pod becomes the shard's primary. The Valkey
	// must have as many shards as the backup (one, for a standalone
	// server). It can only be set at creation, and never changed: once the
	// restored cluster is ready it does nothing more.
	// +optional
	Restore *RestoreSpec `json:"restore,omitempty"`

	// Which endpoint is shown as the preferred endpoint valid values are 'ip', 'hostname', or 'unknown-endpoint'.
	// +kubebuilder:default:="ip"
	// +kubebuilder:validation:Enum=ip;hostname;unknown-endpoint
	// +optional
	ClusterPreferredEndpointType string `json:"clusterPreferredEndpointType,omitempty"`

	// PlatformManagedSecurityContext delegates security context management to the platform.
	// When true, the operator omits the following fields from pod and container security contexts,
	// allowing the platform (e.g., OpenShift) to manage them via SCCs or Pod Security Standards:
	// - RunAsUser, RunAsGroup, FSGroup (user/group IDs)
	// - FSGroupChangePolicy, SupplementalGroups
	// - SELinuxOptions
	// When false (default), these fields are set to explicit values (e.g., 1001 for user/group IDs).
	// +kubebuilder:default:=false
	// +optional
	PlatformManagedSecurityContext bool `json:"platformManagedSecurityContext,omitempty"`
}

// SentinelSpec configures the Sentinels that fail a standalone primary over,
// and the HAProxy that sends clients to it.
// +kubebuilder:validation:XValidation:rule="!has(self.quorum) || self.quorum <= (has(self.replicas) ? self.replicas : 3)",message="quorum cannot be more than the Sentinels' replicas"
type SentinelSpec struct {
	// Replicas is the number of Sentinels. A failover needs a majority of
	// them to agree, so run an odd number, on as many Kubernetes nodes.
	// Changing it adds or removes Sentinels, and rolls them when it moves
	// the default quorum.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default:=3
	// +optional
	Replicas *int32 `json:"replicas,omitempty"`

	// Quorum is how many Sentinels must find the primary down before a
	// failover is attempted. Defaults to a majority of replicas. Changing
	// it rolls the Sentinels.
	// +kubebuilder:validation:Minimum=1
	// +optional
	Quorum *int32 `json:"quorum,omitempty"`

	// MasterName is the name the Sentinels monitor the primary by, which
	// Sentinel clients ask for (Argo CD's --sentinelmaster). It cannot be
	// changed.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9._-]+$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="masterName cannot be changed"
	// +kubebuilder:default:=mymaster
	// +optional
	MasterName string `json:"masterName,omitempty"`

	// DownAfterMilliseconds is how long the primary may not answer before a
	// Sentinel finds it down. Changing it rolls the Sentinels.
	// +kubebuilder:validation:Minimum=1000
	// +kubebuilder:default:=10000
	// +optional
	DownAfterMilliseconds *int32 `json:"downAfterMilliseconds,omitempty"`

	// FailoverTimeout is how long, in milliseconds, a failover may take
	// before another is tried. Changing it rolls the Sentinels.
	// +kubebuilder:validation:Minimum=1000
	// +kubebuilder:default:=180000
	// +optional
	FailoverTimeout *int32 `json:"failoverTimeout,omitempty"`

	// Image runs the Sentinels. Defaults to the Valkey's image, which has
	// valkey-server, and so Sentinel, in it.
	// +optional
	Image string `json:"image,omitempty"`

	// Resources of the Sentinel container. Defaults to 50m CPU and 64Mi
	// memory requested, 128Mi limit.
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// HAProxy configures the proxy in front of the primary.
	// +optional
	HAProxy *HAProxySpec `json:"haproxy,omitempty"`
}

// HAProxySpec configures the HAProxy pods that send clients to the primary.
type HAProxySpec struct {
	// Replicas is the number of HAProxy pods.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default:=2
	// +optional
	Replicas *int32 `json:"replicas,omitempty"`

	// Image to use for HAProxy.
	// +kubebuilder:default:="haproxy:3.4.10-alpine"
	// +optional
	Image string `json:"image,omitempty"`

	// Resources of the HAProxy container. Defaults to 50m CPU and 64Mi
	// memory requested, 256Mi limit.
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`
}

// GlobalMembership makes a Valkey one member of a global Valkey: the
// ValkeyGlobal with the same name in the same namespace.
// +kubebuilder:validation:XValidation:rule="self.member == oldSelf.member",message="member cannot be changed"
type GlobalMembership struct {
	// Member is this Kubernetes cluster's entry in the ValkeyGlobal's
	// spec.members. It is part of every node's announced hostname,
	// <pod>.<member>.<name>-headless.<namespace>.svc.<clusterSetDomain>, so
	// with ClusterMesh it must be the cluster's ClusterMesh name.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +required
	Member string `json:"member"`
}

// RolloutSpec configures how pod template changes are rolled out.
type RolloutSpec struct {
	// Surge starts temporary emptyDir pods (a separate <name>-surge
	// StatefulSet on the new pod template) for the length of a rollout, and
	// removes them once it is done.
	//
	// Without replicas there is one per pod: each shard is failed over to
	// its temporary copy, its pod rolled, and failed back, so the shard only
	// pauses for a graceful failover instead of being down while its pod
	// restarts. This is the default; set it to false to roll the pods one at
	// a time instead.
	//
	// With replicas, setting it to true adds one temporary replica per
	// shard, so no shard drops below replicas+1 copies while its pods are
	// rolled. It is off by default: replicas are failed over to directly.
	//
	// It doubles the pods (and their resource requests) without replicas,
	// adds one per shard with them, and has no effect with external access,
	// whose clients can't reach the temporary pods.
	// +optional
	Surge *bool `json:"surge,omitempty"`
}

// PVCRetentionPolicy says what happens to the data volumes when the Valkey
// is deleted or scaled down.
type PVCRetentionPolicy struct {
	// WhenDeleted is Retain or Delete: whether the volumes are deleted
	// along with the Valkey.
	// +kubebuilder:validation:Enum=Retain;Delete
	// +kubebuilder:default:=Retain
	// +optional
	WhenDeleted appsv1.PersistentVolumeClaimRetentionPolicyType `json:"whenDeleted,omitempty"`

	// WhenScaled is Retain or Delete: whether the volumes of the pods
	// removed by a scale-down are deleted. The operator moves their slots
	// off before the pods go.
	// +kubebuilder:validation:Enum=Retain;Delete
	// +kubebuilder:default:=Retain
	// +optional
	WhenScaled appsv1.PersistentVolumeClaimRetentionPolicyType `json:"whenScaled,omitempty"`
}

// PersistenceMode selects how Valkey saves its dataset to disk.
// +kubebuilder:validation:Enum=none;rdb;aof;rdb+aof
type PersistenceMode string

const (
	// PersistenceNone keeps the dataset in memory only: a restarted node comes
	// back empty.
	PersistenceNone PersistenceMode = "none"
	// PersistenceRDB writes periodic point-in-time snapshots.
	PersistenceRDB PersistenceMode = "rdb"
	// PersistenceAOF logs every write to an append-only file.
	PersistenceAOF PersistenceMode = "aof"
	// PersistenceRDBAndAOF uses both snapshots and the append-only file.
	PersistenceRDBAndAOF PersistenceMode = "rdb+aof"
)

// PersistenceSpec configures how Valkey persists its dataset.
// +kubebuilder:validation:XValidation:rule="!has(self.rdb) || self.mode in ['rdb', 'rdb+aof']",message="rdb settings require mode rdb or rdb+aof"
// +kubebuilder:validation:XValidation:rule="!has(self.aof) || self.mode in ['aof', 'rdb+aof']",message="aof settings require mode aof or rdb+aof"
type PersistenceSpec struct {
	// Mode is none, rdb, aof or rdb+aof. With none, a restarted node comes back
	// empty, so use it only for caches.
	//
	// Changing the mode is applied to running nodes without a restart. The
	// operator waits for every node to write its data in the new format
	// before it updates valkey.conf. Switching to none takes a last snapshot,
	// and a node that restarts later loads the data as of the switch.
	// +kubebuilder:default:=rdb
	// +optional
	Mode PersistenceMode `json:"mode,omitempty"`

	// RDB snapshot settings.
	// +optional
	RDB *RDBSpec `json:"rdb,omitempty"`

	// AOF settings.
	// +optional
	AOF *AOFSpec `json:"aof,omitempty"`
}

// RDBSpec configures RDB snapshots.
type RDBSpec struct {
	// SaveRules are "<seconds> <changes>" pairs: snapshot when at least
	// <changes> writes happened in the last <seconds>. Defaults to
	// ["900 1", "300 10", "60 10000"].
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:Pattern=`^[0-9]+ [0-9]+$`
	// +optional
	// +listType=atomic
	SaveRules []string `json:"saveRules,omitempty"`
}

// AOFSpec configures the append-only file.
type AOFSpec struct {
	// Fsync is how often the AOF is flushed to disk: always (after every
	// write), everysec (lose at most about a second) or no (when the OS
	// decides).
	// +kubebuilder:validation:Enum=always;everysec;no
	// +kubebuilder:default:=everysec
	// +optional
	Fsync string `json:"fsync,omitempty"`
}

// TLSClientAuthSpec configures client certificate authentication.
type TLSClientAuthSpec struct {
	// Mode is Required, to refuse a client without a certificate the CA
	// signed, or Optional, to check a certificate only when a client
	// presents one.
	// +kubebuilder:validation:Enum=Required;Optional
	// +required
	Mode string `json:"mode"`
	// UserFrom logs a client in as the ACL user named by a field of its
	// certificate, without AUTH: CN, its subject's common name. A client
	// whose certificate names no user is the default user, which still
	// needs AUTH. Needs Valkey 9.0 or later.
	// +kubebuilder:validation:Enum=CN
	// +optional
	UserFrom string `json:"userFrom,omitempty"`
}

// The modes of TLSClientAuthSpec.
const (
	TLSClientAuthRequired = "Required"
	TLSClientAuthOptional = "Optional"
)

// ModuleConfig defines a Valkey module to load at startup.
// +kubebuilder:validation:XValidation:rule="!has(self.image) || !(self.path in ['.', '..'] || self.path.endsWith('/') || self.path.endsWith('/.') || self.path.endsWith('/..'))",message="with image, path must name a file in the image, not a directory such as / or .."
type ModuleConfig struct {
	// Path to the module shared library. Without image, it is a path in
	// the Valkey image. With image, it is a path inside that image.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:Pattern=`^[^\s]+$`
	// +required
	Path string `json:"path"`
	// Args are optional arguments passed to the module at load time.
	// +optional
	// +listType=atomic
	Args []string `json:"args,omitempty"`
	// Image holds the module, so it need not be built into the Valkey
	// image. It is mounted read-only into the Valkey container as an image
	// volume: on by default since Kubernetes 1.35 and GA in 1.36. The
	// nodes' container runtime must support image volumes too (containerd
	// 2.1 or later, CRI-O 1.31 or later); with one that does not, the pods
	// fail to start and their events say why. The module must be built for
	// the Valkey version and CPU architecture the pods run. Modules with an
	// image load after those without one. Changing it rolls the pods.
	// +optional
	Image *ModuleImage `json:"image,omitempty"`
}

// ModuleImage is an OCI image or artifact that holds a Valkey module.
type ModuleImage struct {
	// Reference is the image reference, such as
	// registry.example.com/valkey-bloom:1.0.0. Pin a tag or digest:
	// pods pull it when they start, so a moving tag can leave pods on
	// different builds of the module. imagePullSecrets apply.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:Pattern=`^[^\s]+$`
	// +required
	Reference string `json:"reference"` //nolint:kubeapilinter // named as in corev1.ImageVolumeSource, which this mirrors
	// PullPolicy is Always, Never or IfNotPresent. Defaults to Always for
	// a :latest tag and IfNotPresent otherwise.
	// +kubebuilder:validation:Enum=Always;Never;IfNotPresent
	// +optional
	PullPolicy corev1.PullPolicy `json:"pullPolicy,omitempty"`
}

// IssuerRef references a cert-manager issuer. It mirrors the issuerRef of a
// cert-manager Certificate.
type IssuerRef struct {
	// Name of the issuer.
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`
	// Kind of the issuer: Issuer (namespaced, the default, as in
	// cert-manager), ClusterIssuer, or an external issuer's kind.
	// +optional
	Kind string `json:"kind,omitempty"`
	// Group of the issuer. Defaults to cert-manager.io; set it for an
	// external issuer.
	// +optional
	Group string `json:"group,omitempty"`
}

// ExternalAccess defines the external access configuration
// +kubebuilder:validation:XValidation:rule="!has(self.issuerRef) || !has(self.certIssuer)",message="issuerRef replaces certIssuer: set only one of them"
type ExternalAccess struct {
	// Enable external access
	// +kubebuilder:default:=false
	// +optional
	Enabled bool `json:"enabled,omitempty"`

	// External access type
	// LoadBalancer or Proxy, the LoadBalancer type will create a LoadBalancer service for each Valkey Shard (master node)
	// The Proxy type will create a single LoadBalancer service and use an envoy proxy to route traffic to the Valkey Shards
	// +kubebuilder:default:=Proxy
	// +kubebuilder:validation:Enum=LoadBalancer;Proxy
	// +optional
	Type string `json:"type,omitempty"`

	// Proxy Settings
	// +optional
	Proxy *ProxySettings `json:"proxy,omitempty"`

	// LoadBalancer Settings
	// +optional
	LoadBalancer *LoadBalancerSettings `json:"loadBalancer,omitempty"`

	// IssuerRef is the cert-manager issuer for the external access TLS
	// certificate. It replaces certIssuer and certIssuerType; set one or the
	// other. When neither is set, the server certificate's issuer is used.
	// +optional
	IssuerRef *IssuerRef `json:"issuerRef,omitempty"`

	// Cert Issuer for external access TLS certificate.
	//
	// Deprecated: use issuerRef.
	// +optional
	CertIssuer string `json:"certIssuer,omitempty"`

	// Cert Issuer Type for external access TLS certificate. Ignored when
	// issuerRef is set.
	//
	// Deprecated: use issuerRef.kind.
	// +kubebuilder:default:="ClusterIssuer"
	// +kubebuilder:validation:Enum=ClusterIssuer;Issuer
	// +optional
	CertIssuerType string `json:"certIssuerType,omitempty"`

	// Support External DNS
	// +kubebuilder:default:=false
	// +optional
	ExternalDNS bool `json:"externalDNS,omitempty"`
}

// NetworkPolicyType is the kind of policy the operator writes.
// +kubebuilder:validation:Enum=Kubernetes;Calico;Cilium
type NetworkPolicyType string

const (
	// NetworkPolicyKubernetes writes a networking.k8s.io/v1 NetworkPolicy,
	// which any policy-enforcing CNI honors.
	NetworkPolicyKubernetes NetworkPolicyType = "Kubernetes"
	// NetworkPolicyCalico writes a projectcalico.org/v3 NetworkPolicy. It
	// needs the Calico API server.
	NetworkPolicyCalico NetworkPolicyType = "Calico"
	// NetworkPolicyCilium writes a cilium.io/v2 CiliumNetworkPolicy. Its
	// selectors are cluster-aware, so a global Valkey's members in other
	// ClusterMesh clusters are let in by label rather than from anywhere.
	NetworkPolicyCilium NetworkPolicyType = "Cilium"
)

// NetworkPolicySpec configures the ingress policy for the Valkey pods.
//
// The policy always lets in the Valkey's own pods on the client and cluster
// bus ports, and the operator's namespace on the client port. Egress is not
// restricted. With external access of type LoadBalancer, or a global Valkey
// (except with Cilium on ClusterMesh), the client and bus ports are open to
// any source, since the traffic arrives from outside the cluster.
type NetworkPolicySpec struct {
	// Enabled turns the policy on. Turning it off deletes the policy.
	// +kubebuilder:default:=false
	// +optional
	Enabled bool `json:"enabled,omitempty"`

	// Type is Kubernetes (the default), Calico or Cilium.
	// +kubebuilder:default:=Kubernetes
	// +optional
	Type NetworkPolicyType `json:"type,omitempty"`

	// Clients are the sources allowed to connect to the Valkey port (6379).
	// Defaults to every pod in the Valkey's namespace. For Calico and Cilium
	// the peers are translated into their selector syntax.
	// +optional
	// +listType=atomic
	Clients []networkingv1.NetworkPolicyPeer `json:"clients,omitempty"`

	// Metrics are the sources allowed to scrape the exporter port (9121),
	// which is only opened when prometheus or serviceMonitor is set.
	// Defaults to every pod in the cluster.
	// +optional
	// +listType=atomic
	Metrics []networkingv1.NetworkPolicyPeer `json:"metrics,omitempty"`

	// ServiceMesh is the mesh the Valkey's pods are in, which the policy
	// lets through: None (the default) or IstioAmbient. Istio's ambient mode
	// delivers all traffic between pods in the mesh to port 15008 (HBONE),
	// so a policy that doesn't open it cuts the nodes off from each other,
	// the operator and clients. IstioAmbient opens 15008 to every source
	// the policy lets in. A tunnel on 15008 can reach any port of the pod,
	// so with it the policy no longer keeps clients off the cluster bus
	// (16379) or the exporter (9121): restrict those ports with an Istio
	// AuthorizationPolicy.
	// +kubebuilder:default:=None
	// +optional
	ServiceMesh ServiceMeshType `json:"serviceMesh,omitempty"`
}

// ServiceMeshType is the service mesh a NetworkPolicy makes room for.
// +kubebuilder:validation:Enum=None;IstioAmbient
type ServiceMeshType string

const (
	// ServiceMeshNone is no mesh, or one that keeps the ports, as Istio's
	// sidecar mode does.
	ServiceMeshNone ServiceMeshType = "None"
	// ServiceMeshIstioAmbient is Istio's ambient mode.
	ServiceMeshIstioAmbient ServiceMeshType = "IstioAmbient"
)

// PodMetadata are labels and annotations to put on pods.
type PodMetadata struct {
	// Labels to add to the pods.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// Annotations to add to the pods.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
}

// ProxySettings defines the proxy settings
type ProxySettings struct {
	// Image to use for the proxy
	// +kubebuilder:default:="envoyproxy/envoy:v1.40.2"
	// +optional
	Image string `json:"image,omitempty"`
	// Resources requirements and limits for the proxy container
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// Extra Envoy configuration
	// +optional
	ExtraConfig string `json:"extraConfig,omitempty"`

	// Annotations for the proxy service
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`

	// Replicas for the proxy
	// +kubebuilder:default:=1
	// +optional
	Replicas *int32 `json:"replicas,omitempty"`

	// External Hostname for the proxy
	// +optional
	Hostname string `json:"hostname,omitempty"`

	// PodMetadata are labels and annotations for the proxy pods, for
	// example to keep them out of a service mesh, as their traffic comes
	// from outside it.
	// +optional
	PodMetadata *PodMetadata `json:"podMetadata,omitempty"`
}

// LoadBalancerSettings defines the load balancer settings
type LoadBalancerSettings struct {
	// Annotations for the load balancer service
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
}

// The standard conditions of a Valkey.
const (
	// ValkeyConditionReady summarises the others: True while the cluster
	// serves the current spec, that is, while it is Available and not
	// Progressing. False while it is unhealthy, hibernates, is still rolling
	// out a change, could not apply the spec, or its spec is invalid.
	ValkeyConditionReady = "Ready"
	// ValkeyConditionAvailable is True while every node is reachable and the
	// cluster owns every slot.
	ValkeyConditionAvailable = "Available"
	// ValkeyConditionProgressing is True while the operator is changing the
	// cluster: creating it, scaling, resharding, rolling the pods, or
	// switching persistence.
	ValkeyConditionProgressing = "Progressing"
	// ValkeyConditionDegraded is True when the last reconcile failed, or the
	// spec cannot be acted on.
	ValkeyConditionDegraded = "Degraded"
)

// ValkeyStatus defines the observed state of Valkey
type ValkeyStatus struct {
	// ObservedGeneration is the metadata.generation of the spec the operator
	// last acted on. A reconcile that fails before acting on a new spec
	// leaves it behind. Until it equals metadata.generation, the rest of the
	// status describes an older spec.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Conditions are the Valkey's standard conditions (Ready, Available,
	// Progressing, Degraded) and the feature conditions (PersistenceApplied,
	// Hibernated, Paused, UpgradePending, StorageSynced,
	// PVCRetentionPolicyApplied, ConfigApplied, ConfigDrift, UsersApplied).
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty" patchStrategy:"merge" patchMergeKey:"type" protobuf:"bytes,1,rep,name=conditions"`

	// Ready is the result of the last health check, as the Available
	// condition is. It is not the Ready condition: it stays true while a
	// change rolls out. Clients should read the Ready condition, which also
	// says why; this field is kept for compatibility and will be removed in
	// a future API version.
	// +optional
	Ready bool `json:"ready"`

	// Persistence is the persistence configuration every node has switched
	// to. valkey.conf is rendered from it, not from spec.persistence, so a
	// node that restarts in the middle of a mode change starts with a
	// configuration that matches the files on its disk.
	// +optional
	Persistence *PersistenceSpec `json:"persistence,omitempty"`

	// PersistenceSwitch tracks a persistence change that is in progress. It
	// is cleared once every node runs status.persistence alone.
	// +optional
	PersistenceSwitch *PersistenceSwitchStatus `json:"persistenceSwitch,omitempty"`

	// SlotMigration is the slot migration the nodes are running for the
	// operator, until it has seen it end (Valkey 9 and later, which migrate
	// slots in the background).
	// +optional
	SlotMigration *SlotMigrationStatus `json:"slotMigration,omitempty"`

	// Workload is what the pods are made from. After an operator upgrade it
	// shows which Valkeys have moved to the new version and images, and which
	// still wait (the UpgradePending condition).
	// +optional
	Workload *WorkloadStatus `json:"workload,omitempty"`

	// NetworkPolicy is the type of the network policy the operator last
	// applied, so it can delete it when the type changes or the policy is
	// turned off.
	// +optional
	NetworkPolicy NetworkPolicyType `json:"networkPolicy,omitempty"`

	// ACLRevision is the revision of the ACL file every node runs: the
	// default and internal users, and the ValkeyUsers.
	// +optional
	ACLRevision string `json:"aclRevision,omitempty"`

	// Nodes is what each Valkey server last reported about itself, one
	// entry per pod, ordered by pod ordinal. It is refreshed while the
	// operator checks the cluster's health, and cleared once the Valkey
	// starts to hibernate.
	// +optional
	// +listType=map
	// +listMapKey=name
	Nodes []NodeStatus `json:"nodes,omitempty"`

	// LiveConfig is what the operator last set each live directive of
	// spec.extraConfig to, once every node ran it (see the ConfigApplied
	// condition). A node that runs another value was changed by something
	// else: see ConfigDrift.
	// +optional
	// +listType=map
	// +listMapKey=directive
	LiveConfig []LiveConfigValue `json:"liveConfig,omitempty"`

	// ConfigDrift lists the live directives a node runs with a value the
	// operator did not give it and has not set back: one that
	// spec.extraConfig doesn't set, which the operator only reports, or
	// one the node refused to have set back. The ConfigDrift condition
	// sums it up, and a ConfigDrift event is raised when an entry appears.
	// +optional
	// +listType=map
	// +listMapKey=pod
	// +listMapKey=directive
	ConfigDrift []ConfigDrift `json:"configDrift,omitempty"`
}

// LiveConfigValue is the value the operator set a live directive to.
type LiveConfigValue struct {
	// Directive is the valkey.conf directive, e.g. maxmemory-policy.
	// +required
	Directive string `json:"directive"`

	// Value is the value spec.extraConfig gives it.
	// +required
	Value string `json:"value"`

	// AppliedAt is when every node first ran Value.
	// +required
	AppliedAt metav1.Time `json:"appliedAt"`
}

// ConfigDrift is a live directive that a node runs with a value the operator
// did not give it.
type ConfigDrift struct {
	// Pod is the node's pod.
	// +required
	Pod string `json:"pod"`

	// Directive is the valkey.conf directive, e.g. maxmemory-policy.
	// +required
	Directive string `json:"directive"`

	// Expected is the value the node should run: the one spec.extraConfig
	// gives the directive, or else the one the node started with, from the
	// operator's valkey.conf or Valkey's built-in default.
	// +required
	Expected string `json:"expected"`

	// Live is the value the node runs.
	// +required
	Live string `json:"live"`

	// Declared is true when spec.extraConfig sets the directive. The
	// operator sets a declared directive back; one stays listed only while
	// the node refuses that.
	// +optional
	Declared bool `json:"declared,omitempty"`
}

// NodeStatus is one Valkey server's view of itself.
type NodeStatus struct {
	// Name is the pod name.
	// +required
	Name string `json:"name"`

	// ID is the node's cluster node ID. It is empty for a standalone server
	// and for a node that hasn't answered yet.
	// +optional
	ID string `json:"id,omitempty"`

	// Role is primary or replica. It is empty for a node that hasn't
	// answered.
	// +optional
	// +kubebuilder:validation:Enum=primary;replica
	Role string `json:"role,omitempty"`

	// Primary is the pod name of a replica's primary, or its node ID when
	// the primary isn't one of this Valkey's pods.
	// +optional
	Primary string `json:"primary,omitempty"`

	// Slots are the hash slots a primary owns, e.g. "0-5460" or
	// "0-100,200-300".
	// +optional
	Slots string `json:"slots,omitempty"`

	// Synced is true for a replica with a live, fully synced link to its
	// primary.
	// +optional
	Synced bool `json:"synced,omitempty"`

	// Reachable is true when the operator could query the node.
	// +required
	Reachable bool `json:"reachable"`

	// Host is the Kubernetes node the pod runs on.
	// +optional
	Host string `json:"host,omitempty"`

	// Zone is the host's topology.kubernetes.io/zone label.
	// +optional
	Zone string `json:"zone,omitempty"`
}

// WorkloadStatus describes the pod template of the Valkey's StatefulSet.
// While a rollout is in progress, some pods still run an older one.
type WorkloadStatus struct {
	// OperatorVersion is the version of the operator the pod template is
	// from. It is empty when that operator did not record it.
	// +optional
	OperatorVersion string `json:"operatorVersion,omitempty"`
	// ValkeyImage is the image of the Valkey server.
	// +optional
	ValkeyImage string `json:"valkeyImage,omitempty"`
	// ExporterImage is the image of the metrics exporter, when there is one.
	// +optional
	ExporterImage string `json:"exporterImage,omitempty"`
}

// SlotMigrationStatus is a running slot migration.
type SlotMigrationStatus struct {
	// Name is the migration's name in the source's CLUSTER
	// GETSLOTMIGRATIONS.
	// +required
	Name string `json:"name"`
	// Source is the pod the slots move from.
	// +required
	Source string `json:"source"`
	// Target is the pod the slots move to.
	// +required
	Target string `json:"target"`
	// Slots is how many slots move.
	// +required
	Slots int32 `json:"slots"`
	// StartedAt is when the operator started the migration.
	// +optional
	StartedAt *metav1.Time `json:"startedAt,omitempty"`
}

// PersistenceSwitchStatus tracks a persistence change across reconciles.
type PersistenceSwitchStatus struct {
	// Target is the configuration being switched to.
	// +optional
	Target *PersistenceSpec `json:"target,omitempty"`

	// Snapshots records, per pod, the snapshot the switch waits for.
	// +optional
	Snapshots map[string]PersistenceSnapshotStatus `json:"snapshots,omitempty"`

	// ConfigUpdatedAt is when status.persistence and valkey.conf moved to
	// Target. The settings Target drops are only turned off once pods have
	// had time to see the new valkey.conf.
	// +optional
	ConfigUpdatedAt *metav1.Time `json:"configUpdatedAt,omitempty"`
}

// PersistenceSnapshotStatus is the snapshot a switch waits for on one node.
type PersistenceSnapshotStatus struct {
	// RunID identifies the Valkey process the count belongs to. A node that
	// restarts gets a new one and needs a new snapshot.
	// +required
	RunID string `json:"runID"`
	// Saves is the node's rdb_saves count when the wait began. Any later
	// snapshot on the same process counts.
	// +required
	Saves int64 `json:"saves"`
	// Done is set once the node has completed a snapshot after Saves.
	// +optional
	Done bool `json:"done,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=vk
// The StatefulSet controller labels a StatefulSet's revisions and pods with
// <statefulset>-<hash>, a label value of at most 63 characters, so a
// StatefulSet's name has at most 52. A PerNode node's is <name>-<i>: 47
// leaves room for 9999 nodes.
// +kubebuilder:validation:XValidation:rule="!has(self.spec) || !has(self.spec.workloadModel) || self.spec.workloadModel != 'PerNode' || size(self.metadata.name) <= 47",message="the name of a PerNode Valkey can have at most 47 characters: its nodes' StatefulSets are <name>-<i>"
// The Sentinels' StatefulSet is <name>-sentinel: 43 leaves it 52.
// +kubebuilder:validation:XValidation:rule="!has(self.spec) || !has(self.spec.sentinel) || size(self.metadata.name) <= 43",message="the name of a Valkey with sentinel can have at most 43 characters: its Sentinels' StatefulSet is <name>-sentinel"

// Valkey is the Schema for the valkeys API
// +kubebuilder:printcolumn:name="Ready",type="string",JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type="string",priority=1,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:printcolumn:name="Nodes",type="integer",JSONPath=".spec.nodes"
// +kubebuilder:printcolumn:name="Replicas",type="integer",JSONPath=".spec.replicas"
// +kubebuilder:printcolumn:name="Volume Permissions",type="boolean",priority=1,JSONPath=".spec.volumePermissions"
// +kubebuilder:printcolumn:name="Image",type="string",priority=1,JSONPath=".spec.image"
type Valkey struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +optional
	Spec ValkeySpec `json:"spec,omitempty"`
	// +optional
	Status ValkeyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ValkeyList contains a list of Valkey
type ValkeyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Valkey `json:"items"`
}

// PrimaryPlacement says whether the operator spreads the primaries.
// +kubebuilder:validation:Enum=Spread;Any
type PrimaryPlacement string

const (
	// PrimarySpread spreads the primaries over the nodes and zones.
	PrimarySpread PrimaryPlacement = "Spread"
	// PrimaryAny leaves the primaries where they are.
	PrimaryAny PrimaryPlacement = "Any"
)

// TakeoverPolicy says who decides on a CLUSTER FAILOVER TAKEOVER.
// +kubebuilder:validation:Enum=Automatic;Manual
type TakeoverPolicy string

const (
	// TakeoverAutomatic lets the operator promote the replica on its own.
	TakeoverAutomatic TakeoverPolicy = "Automatic"
	// TakeoverManual waits for the hyperspike.io/approve-takeover annotation.
	TakeoverManual TakeoverPolicy = "Manual"
)

// WorkloadModel is how a Valkey's nodes are run.
// +kubebuilder:validation:Enum=StatefulSet;PerNode
type WorkloadModel string

const (
	// WorkloadStatefulSet runs every node in one StatefulSet.
	WorkloadStatefulSet WorkloadModel = "StatefulSet"
	// WorkloadPerNode runs each node in a StatefulSet of its own.
	WorkloadPerNode WorkloadModel = "PerNode"
)
