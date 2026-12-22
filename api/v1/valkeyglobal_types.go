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
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// GlobalNetwork says how the nodes of different Kubernetes clusters reach
// each other.
// +kubebuilder:validation:Enum=ClusterMesh;LoadBalancer
type GlobalNetwork string

const (
	// GlobalNetworkClusterMesh relies on pod IPs being routable between the
	// clusters, as with Cilium ClusterMesh, and on clusterset DNS names
	// (<pod>.<member>.<name>-headless.<namespace>.svc.<clusterSetDomain>) for
	// the seeds and the TLS hostnames.
	GlobalNetworkClusterMesh GlobalNetwork = "ClusterMesh"
	// GlobalNetworkLoadBalancer is for clusters without a shared pod
	// network. Every pod gets its own LoadBalancer Service, and its node
	// announces the LoadBalancer IP (cluster-announce-ip) before it meets
	// another member, so the other members reach it there. The nodes still
	// announce their clusterset hostnames, which only name the member and
	// need not resolve. Every member must list seeds: addresses the other
	// members can reach, such as a LoadBalancer in front of the member's
	// pods.
	GlobalNetworkLoadBalancer GlobalNetwork = "LoadBalancer"
)

// GlobalPlacement says where the primaries live.
// +kubebuilder:validation:Enum=Home;Spread
type GlobalPlacement string

const (
	// GlobalPlacementHome keeps every primary in the home. Losing the home
	// stops automatic failover (no majority of primaries is left), so a
	// partition can't produce two primaries for one slot; recovery is a
	// promotion (a higher homeEpoch).
	GlobalPlacementHome GlobalPlacement = "Home"
	// GlobalPlacementSpread spreads the primaries over the members: shard i
	// belongs to the i-th member, in name order, modulo the member count.
	// Every member runs a pod for every shard, so each shard has replicas
	// in the other members, and Valkey's own failover survives the loss of
	// any one member without a spec change. The home only creates the
	// slots and is the member the others meet first. Shards can't change,
	// and changing the members takes a higher homeEpoch.
	GlobalPlacementSpread GlobalPlacement = "Spread"
)

// GlobalLoadBalancer configures the per-pod Services of network
// LoadBalancer.
type GlobalLoadBalancer struct {
	// Annotations are set on every per-pod LoadBalancer Service, for the
	// cloud's load balancer settings (internal, a fixed address pool).
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Condition types of a ValkeyGlobal.
const (
	// GlobalConditionReady is true when every member is reachable (as
	// status.members reports them) and this member's nodes see a healthy
	// cluster.
	GlobalConditionReady = "Ready"
	// GlobalConditionMemberMismatch is true when this cluster's Valkey
	// disagrees with the ValkeyGlobal (nodes, tls or auth).
	GlobalConditionMemberMismatch = "MemberMismatch"
	// GlobalConditionSplitHome is true when another member announces a
	// higher homeEpoch than this copy of the spec (reason StaleSpec), or the
	// same epoch with a different home (ConflictingHome). This member then
	// acts as a satellite until the copies agree.
	GlobalConditionSplitHome = "SplitHome"
	// GlobalConditionPromotion is true while the home moves the shards of
	// another member to its own nodes. False reports why it can't proceed
	// (ShardWithoutLocalReplica, UnknownEpoch), that it is done (Complete),
	// or that this member is not the home (NotHome, SplitHome).
	GlobalConditionPromotion = "Promotion"
	// GlobalConditionUnsupportedVersion is true while a node runs a Valkey
	// older than GlobalMinMajorVersion. The home holds resharding until it
	// clears.
	GlobalConditionUnsupportedVersion = "UnsupportedVersion"
	// GlobalConditionServiceExported is true once this member's headless
	// Service is exported with an MCS ServiceExport, which serves the
	// clusterset names the nodes announce. False when the MCS API is not
	// installed: the seeds then have to be addresses.
	GlobalConditionServiceExported = "ServiceExported"
)

// GlobalMinMajorVersion is the oldest Valkey major version a global cluster
// runs. Valkey 9 moves slots with CLUSTER MIGRATESLOTS, which streams a slot
// range and flips its ownership atomically: over a WAN, the key-by-key
// MIGRATE of older versions is slow, and a failed batch leaves a slot split
// between two regions.
const GlobalMinMajorVersion = 9

// GlobalMember is one Kubernetes cluster taking part in a global Valkey.
type GlobalMember struct {
	// Name identifies the member. It is part of every node's announced
	// hostname, so it is a DNS label and can't be renamed.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +required
	Name string `json:"name"`

	// Seeds are host:port addresses of this member's nodes that the other
	// members meet first. Any reachable node will do. They default to the
	// member's first pod under the clusterset domain,
	// <name>-0.<member>.<name>-headless.<namespace>.svc.<clusterSetDomain>:6379.
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=1
	// +optional
	// +listType=atomic
	Seeds []string `json:"seeds,omitempty"`
}

// ValkeyGlobalSpec is the contract every member of a global Valkey shares.
// The same spec is applied in every member cluster (GitOps keeps the copies
// in sync); a Valkey with spec.global set joins the ValkeyGlobal of the same
// name and namespace as the member spec.global.member names. Every node must
// run Valkey 9 or later (GlobalMinMajorVersion).
// +kubebuilder:validation:XValidation:rule="self.members.exists(m, m.name == self.home)",message="home must be one of the members"
// +kubebuilder:validation:XValidation:rule="self.tls",message="tls is required: the plaintext cluster bus authenticates nothing, so any host that reaches port 16379 could join the cluster and take its slots"
// +kubebuilder:validation:XValidation:rule="has(self.servicePassword) != (has(self.anonymousAuth) && self.anonymousAuth)",message="set servicePassword, or anonymousAuth: true; a generated password would differ per member"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.homeEpoch) || self.homeEpoch >= oldSelf.homeEpoch",message="homeEpoch must not decrease"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.home) || self.home == oldSelf.home || self.homeEpoch > oldSelf.homeEpoch",message="moving the home requires a higher homeEpoch"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.network) || self.network == oldSelf.network",message="network cannot be changed"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.clusterSetDomain) || self.clusterSetDomain == oldSelf.clusterSetDomain",message="clusterSetDomain cannot be changed: it is part of every node's hostname"
// +kubebuilder:validation:XValidation:rule="!has(self.network) || self.network != 'LoadBalancer' || self.members.all(m, has(m.seeds) && size(m.seeds) > 0)",message="network LoadBalancer needs seeds on every member: the clusterset names don't resolve across clusters"
// +kubebuilder:validation:XValidation:rule="!has(self.loadBalancer) || (has(self.network) && self.network == 'LoadBalancer')",message="loadBalancer applies only to network LoadBalancer"
// +kubebuilder:validation:XValidation:rule="(has(self.placement) ? self.placement : 'Home') == (has(oldSelf.placement) ? oldSelf.placement : 'Home')",message="placement cannot be changed"
// +kubebuilder:validation:XValidation:rule="!has(self.placement) || self.placement != 'Spread' || size(self.members) >= 3",message="placement Spread needs at least 3 members: with 2, losing either leaves no majority of primaries"
// +kubebuilder:validation:XValidation:rule="!has(self.placement) || self.placement != 'Spread' || (has(self.shards) ? self.shards : 3) - ((has(self.shards) ? self.shards : 3) + size(self.members) - 1) / size(self.members) >= (has(self.shards) ? self.shards : 3) / 2 + 1",message="placement Spread: losing the member with the most shards must leave a majority of primaries; use more shards, or a shard count that divides evenly over the members"
// +kubebuilder:validation:XValidation:rule="!has(self.placement) || self.placement != 'Spread' || (has(self.shards) ? self.shards : 3) == (has(oldSelf.shards) ? oldSelf.shards : 3)",message="shards cannot be changed with placement Spread"
// +kubebuilder:validation:XValidation:rule="!has(self.placement) || self.placement != 'Spread' || (size(self.members) == size(oldSelf.members) && self.members.all(m, oldSelf.members.exists(o, o.name == m.name))) || self.homeEpoch > oldSelf.homeEpoch",message="changing the members of placement Spread moves shards between them and requires a higher homeEpoch"
type ValkeyGlobalSpec struct {
	// Members are the Kubernetes clusters the Valkey spans.
	// +kubebuilder:validation:MinItems=2
	// +kubebuilder:validation:MaxItems=9
	// +listType=map
	// +listMapKey=name
	// +required
	Members []GlobalMember `json:"members"`

	// Home is the member that holds every primary and alone plans the slot
	// space (creating shards, resharding, scaling). The others only add
	// replicas. Losing the home stops automatic failover, by design: moving
	// the home to a surviving member (with a higher homeEpoch) promotes its
	// replicas. With placement Spread the home only creates the slots and
	// is the member the others meet first.
	// +kubebuilder:validation:MinLength=1
	// +required
	Home string `json:"home"`

	// HomeEpoch numbers the home assignments. It must increase whenever home
	// changes, so that a member coming back with an old copy of the spec
	// knows it was superseded instead of taking its primaries back.
	// +kubebuilder:default:=1
	// +kubebuilder:validation:Minimum=1
	// +optional
	HomeEpoch int64 `json:"homeEpoch,omitempty"`

	// Shards is the number of primaries. Every member's Valkey must have the
	// same spec.nodes; only the home acts on a change.
	// +kubebuilder:default:=3
	// +kubebuilder:validation:Minimum=1
	// +optional
	Shards int32 `json:"shards,omitempty"`

	// Network is how nodes in different clusters reach each other.
	// +kubebuilder:default:=ClusterMesh
	// +optional
	Network GlobalNetwork `json:"network,omitempty"`

	// LoadBalancer configures the per-pod Services of network LoadBalancer.
	// +optional
	LoadBalancer *GlobalLoadBalancer `json:"loadBalancer,omitempty"`

	// Placement is where the primaries live: all in the home (Home), or
	// spread over the members (Spread), which needs at least 3 members.
	// +kubebuilder:default:=Home
	// +optional
	Placement GlobalPlacement `json:"placement,omitempty"`

	// ClusterSetDomain is the DNS domain that resolves the members' pods
	// across clusters (MCS clusterset DNS).
	// +kubebuilder:default:="clusterset.local"
	// +optional
	ClusterSetDomain string `json:"clusterSetDomain,omitempty"`

	// TLS must be true and match every member's spec.tls. The cluster bus
	// (port 16379) has no authentication of its own: without TLS any host
	// that reaches it can join the cluster, take slots and drop keys, and a
	// global cluster exposes the bus to other clusters (and, with network
	// LoadBalancer, to whatever reaches the load balancers). With TLS, Valkey
	// requires a certificate from every node on the bus, so the members'
	// issuers must chain to the same CA, and that CA must sign certificates
	// only for these Valkeys: anyone holding one it signed can join.
	// +kubebuilder:default:=true
	// +optional
	TLS bool `json:"tls,omitempty"`

	// ServicePassword points at the password Secret, which must hold the same
	// password in every member cluster. Every member Valkey's
	// spec.servicePassword must name the same Secret and key: a member that
	// doesn't reports MemberMismatch and waits.
	// +optional
	ServicePassword *corev1.SecretKeySelector `json:"servicePassword,omitempty"`

	// AnonymousAuth runs every member without a password.
	// +kubebuilder:default:=false
	// +optional
	AnonymousAuth bool `json:"anonymousAuth,omitempty"`
}

// GlobalMemberStatus is what this cluster's operator observes of one member,
// from the Valkey cluster itself.
type GlobalMemberStatus struct {
	// Name of the member.
	// +required
	Name string `json:"name"`
	// Nodes is how many of the member's nodes the cluster knows.
	// +required
	Nodes int32 `json:"nodes"`
	// Primaries is how many of them are primaries owning slots.
	// +required
	Primaries int32 `json:"primaries"`
	// Reachable is false when the member's nodes are flagged fail or
	// pfail, or none are known.
	// +required
	Reachable bool `json:"reachable"`
}

// ValkeyGlobalStatus is this cluster's view of the global Valkey. Each member
// cluster writes its own copy.
type ValkeyGlobalStatus struct {
	// ObservedGeneration is the generation the status describes.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Member is the local member: the spec.global.member of this cluster's
	// Valkey of the same name, if there is one.
	// +optional
	Member string `json:"member,omitempty"`

	// HomeEpoch is the highest home epoch any node of the cluster announces.
	// When it is greater than spec.homeEpoch, this copy of the spec is stale.
	// +optional
	HomeEpoch int64 `json:"homeEpoch,omitempty"`

	// PromotedEpoch is the homeEpoch at which this member, as the home, last
	// found no node of another member owning slots. While it is below
	// spec.homeEpoch, and that epoch is above 1 (epoch 1 is the first home,
	// not a promotion), a promotion is pending, and the home may take over the
	// shards of another member's failing primaries (CLUSTER FAILOVER
	// TAKEOVER). Once it is recorded, it never takes over a shard again
	// until the home moves.
	// +optional
	PromotedEpoch int64 `json:"promotedEpoch,omitempty"`

	// Members are the members as the cluster sees them.
	// +listType=map
	// +listMapKey=name
	// +optional
	Members []GlobalMemberStatus `json:"members,omitempty"`

	// Conditions: Ready, MemberMismatch, UnsupportedVersion,
	// ServiceExported, SplitHome and Promotion.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=vkg

// ValkeyGlobal is one Valkey Cluster spanning several Kubernetes clusters.
// +kubebuilder:printcolumn:name="Home",type="string",JSONPath=".spec.home"
// +kubebuilder:printcolumn:name="Epoch",type="integer",JSONPath=".spec.homeEpoch"
// +kubebuilder:printcolumn:name="Member",type="string",JSONPath=".status.member"
// +kubebuilder:printcolumn:name="Shards",type="integer",JSONPath=".spec.shards"
// +kubebuilder:printcolumn:name="Ready",type="string",JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
type ValkeyGlobal struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +optional
	Spec ValkeyGlobalSpec `json:"spec,omitempty"`
	// +optional
	Status ValkeyGlobalStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ValkeyGlobalList contains a list of ValkeyGlobal
type ValkeyGlobalList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ValkeyGlobal `json:"items"`
}
