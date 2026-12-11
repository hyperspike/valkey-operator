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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// PendingPolicy says what happens to a stale consumer's pending entries.
// +kubebuilder:validation:Enum=claim;drop
type PendingPolicy string

const (
	// PendingClaim moves the entries to reap.claimTo before the consumer is
	// deleted, so they stay tracked and can be claimed again by a worker.
	PendingClaim PendingPolicy = "claim"
	// PendingDrop deletes the consumer with its entries: they stay in the
	// stream but are no longer pending for the group.
	PendingDrop PendingPolicy = "drop"
)

// ValkeyRef points at a Valkey in the same namespace.
type ValkeyRef struct {
	// Name of the Valkey.
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`
}

// StreamReapSpec configures how stale consumers are removed.
type StreamReapSpec struct {
	// IdleAfter is how long a consumer may go without issuing a command
	// against the group (XINFO CONSUMERS "idle") before it is stale. It is
	// never judged on "inactive", which only advances on successful reads, so
	// a consumer that keeps polling a quiet stream is not reaped. The idle
	// time counts from when a command was issued, so it keeps growing while
	// a client is blocked in XREADGROUP or busy with an entry: IdleAfter must
	// be longer than the clients' BLOCK timeout (never BLOCK 0) and than the
	// longest time they spend on an entry. "0s" turns the idle check off,
	// leaving only podSelector.
	// +kubebuilder:default:="10m"
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="idleAfter must not be negative"
	// +optional
	IdleAfter *metav1.Duration `json:"idleAfter,omitempty"`

	// PodSelector, when set, also treats a consumer as stale as soon as its
	// name matches neither the name, hostname nor IP of a pod the selector
	// selects in this namespace. Use it when clients name their consumers
	// after their pod; consumers named any other way are reaped right away.
	// +optional
	PodSelector *metav1.LabelSelector `json:"podSelector,omitempty"`

	// Pending says what happens to a stale consumer's pending entries:
	// "claim" moves them to claimTo first, "drop" deletes them with the
	// consumer.
	// +kubebuilder:default:=claim
	// +optional
	Pending PendingPolicy `json:"pending,omitempty"`

	// ClaimTo is the consumer that receives the pending entries of reaped
	// consumers. XCLAIM creates it if needed, so it is a fixed name: it is
	// never reaped itself. Workers can take the entries over with XAUTOCLAIM
	// once they are idle.
	// +kubebuilder:default:=reaper
	// +kubebuilder:validation:MinLength=1
	// +optional
	ClaimTo string `json:"claimTo,omitempty"`
}

// ValkeyStreamGroupSpec defines the desired state of ValkeyStreamGroup
type ValkeyStreamGroupSpec struct {
	// ValkeyRef is the Valkey holding the stream.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="valkeyRef is immutable"
	// +required
	ValkeyRef ValkeyRef `json:"valkeyRef"`

	// Stream is the stream key.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="stream is immutable"
	// +required
	Stream string `json:"stream"`

	// Group is the consumer group.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="group is immutable"
	// +required
	Group string `json:"group"`

	// Create creates the group (and the stream, with MKSTREAM) when it does
	// not exist. Otherwise a missing group is only reported.
	// +kubebuilder:default:=false
	// +optional
	Create bool `json:"create,omitempty"`

	// StartID is the ID the group starts reading from when it is created:
	// "$" for new entries only, "0" for the whole stream.
	// +kubebuilder:default:="$"
	// +kubebuilder:validation:MinLength=1
	// +optional
	StartID string `json:"startID,omitempty"`

	// Reap configures how stale consumers are removed.
	// +kubebuilder:default:={}
	// +optional
	Reap StreamReapSpec `json:"reap,omitempty"`

	// Interval is how often the consumers are checked.
	// +kubebuilder:default:="1m"
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('5s')",message="interval must be at least 5s"
	// +optional
	Interval *metav1.Duration `json:"interval,omitempty"`
}

// ValkeyStreamGroupStatus defines the observed state of ValkeyStreamGroup
type ValkeyStreamGroupStatus struct {
	// ObservedGeneration is the generation the status describes.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Conditions: Ready is true once the group exists and was checked.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty" patchStrategy:"merge" patchMergeKey:"type"`

	// Consumers is the number of consumers in the group at the last check,
	// after reaping.
	// +optional
	Consumers int32 `json:"consumers"`

	// Pending is the number of entries pending for the group at the last
	// check.
	// +optional
	Pending int64 `json:"pending"`

	// Reaped is the total number of consumers deleted.
	// +optional
	Reaped int64 `json:"reaped"`

	// PendingReclaimed is the total number of pending entries moved to
	// reap.claimTo.
	// +optional
	PendingReclaimed int64 `json:"pendingReclaimed"`

	// PendingDropped is the total number of pending entries discarded with
	// their consumer. It only grows with pending: drop, or when entries are
	// delivered to a consumer between the claim and the delete.
	// +optional
	PendingDropped int64 `json:"pendingDropped"`

	// LastReapTime is when a consumer was last deleted.
	// +optional
	LastReapTime *metav1.Time `json:"lastReapTime,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=vsg

// ValkeyStreamGroup manages a stream consumer group: it can create the
// group, and it deletes consumers that went away (stale pods after a
// rollout, say) after moving their pending entries to a fixed consumer.
// +kubebuilder:printcolumn:name="Valkey",type="string",JSONPath=".spec.valkeyRef.name"
// +kubebuilder:printcolumn:name="Stream",type="string",JSONPath=".spec.stream"
// +kubebuilder:printcolumn:name="Group",type="string",JSONPath=".spec.group"
// +kubebuilder:printcolumn:name="Ready",type="string",JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Consumers",type="integer",JSONPath=".status.consumers"
// +kubebuilder:printcolumn:name="Pending",type="integer",JSONPath=".status.pending"
// +kubebuilder:printcolumn:name="Reaped",type="integer",JSONPath=".status.reaped"
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
type ValkeyStreamGroup struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +optional
	Spec ValkeyStreamGroupSpec `json:"spec,omitempty"`
	// +optional
	Status ValkeyStreamGroupStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ValkeyStreamGroupList contains a list of ValkeyStreamGroup
type ValkeyStreamGroupList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ValkeyStreamGroup `json:"items"`
}
