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

// UserPasswordSecret names the key of a Secret that holds a user's password.
type UserPasswordSecret struct {
	// Name of the Secret, in the ValkeyUser's namespace.
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`

	// Key of the password in the Secret.
	// +kubebuilder:default:=password
	// +kubebuilder:validation:MinLength=1
	// +optional
	Key string `json:"key,omitempty"`
}

// ValkeyUserSpec defines the desired state of ValkeyUser.
//
// The user starts with no keys, no channels and no commands: keys, channels,
// commands and rules grant them. Each item is one ACL rule and may not hold
// whitespace.
// +kubebuilder:validation:XValidation:rule="has(self.username) == has(oldSelf.username) && (!has(self.username) || self.username == oldSelf.username)",message="username is immutable"
type ValkeyUserSpec struct {
	// ValkeyRef is the Valkey the user is defined on, in the same namespace.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="valkeyRef is immutable"
	// +required
	ValkeyRef ValkeyRef `json:"valkeyRef"`

	// Username is the ACL user's name. It defaults to the ValkeyUser's name.
	// "default" and names that start with "_" are the operator's.
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._@:-]*$`
	// +kubebuilder:validation:XValidation:rule="self != 'default'",message="the default user is the operator's"
	// +optional
	Username string `json:"username,omitempty"`

	// Enabled turns the user on. A user that is off can't authenticate;
	// its connections stay open.
	// +kubebuilder:default:=true
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	// PasswordSecret holds the user's password. When it is not set, the
	// operator generates one into a Secret named after the ValkeyUser
	// (status.secretName), with the username, host, port and a URI next to
	// it. The server stores the password's SHA-256 only.
	// +optional
	PasswordSecret *UserPasswordSecret `json:"passwordSecret,omitempty"`

	// RotationGracePeriod is how long the previous password keeps working
	// after the password changes, so clients can move to the new one. "0s"
	// drops it at once.
	// +kubebuilder:default:="5m"
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="rotationGracePeriod must not be negative"
	// +optional
	RotationGracePeriod *metav1.Duration `json:"rotationGracePeriod,omitempty"`

	// Keys are the key patterns the user may access: "orders:*" or
	// "~orders:*" for read and write, "%R~orders:*" for read only,
	// "%W~orders:*" for write only.
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=512
	// +kubebuilder:validation:items:Pattern=`^\S+$`
	// +listType=atomic
	// +optional
	Keys []string `json:"keys,omitempty"`

	// Channels are the Pub/Sub channel patterns the user may access:
	// "orders.*" or "&orders.*".
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=512
	// +kubebuilder:validation:items:Pattern=`^\S+$`
	// +listType=atomic
	// +optional
	Channels []string `json:"channels,omitempty"`

	// Commands allow and deny commands and categories, in order: "+@read",
	// "+get", "-@dangerous", "+config|get".
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MinLength=2
	// +kubebuilder:validation:items:MaxLength=256
	// +kubebuilder:validation:items:Pattern=`^[+-]\S+$`
	// +listType=atomic
	// +optional
	Commands []string `json:"commands,omitempty"`

	// Rules are raw ACL SETUSER rules, applied after keys, channels and
	// commands, for what those don't cover: a selector such as
	// "(~logs:* +@read)" is one item. The password and whether the user is
	// on are not set here: rules that would (on, off, nopass, resetpass,
	// reset, and those starting with >, <, # or !) are refused.
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=512
	// +kubebuilder:validation:items:Pattern=`^(\S+|\([^()\r\n]+\))$`
	// +kubebuilder:validation:XValidation:rule="self.all(r, !(r.lowerAscii() in ['on', 'off', 'nopass', 'resetpass', 'reset']) && !r.startsWith('>') && !r.startsWith('<') && !r.startsWith('#') && !r.startsWith('!'))",message="rules may not set the password or turn the user on or off"
	// +listType=atomic
	// +optional
	Rules []string `json:"rules,omitempty"`
}

// ValkeyUser condition types.
const (
	// ValkeyUserReady is True once every node of the Valkey runs the user as
	// the spec and password Secret have it.
	ValkeyUserReady = "Ready"
	// ValkeyUserAccepted is True once the Valkey accepted the user's rules.
	// A spec it refuses leaves the user as it was.
	ValkeyUserAccepted = "Accepted"
	// ValkeyUserSecretReady is True once the password Secret holds a
	// password.
	ValkeyUserSecretReady = "SecretReady"
)

// ValkeyUserStatus defines the observed state of ValkeyUser.
type ValkeyUserStatus struct {
	// ObservedGeneration is the generation the status describes.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Conditions: Ready, Accepted and SecretReady.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty" patchStrategy:"merge" patchMergeKey:"type"`

	// Username is the ACL user's name.
	// +optional
	Username string `json:"username,omitempty"`

	// SecretName is the Secret holding the password: spec.passwordSecret's,
	// or the one the operator generated.
	// +optional
	SecretName string `json:"secretName,omitempty"`

	// AcceptedGeneration is the last generation whose rules the Valkey
	// accepted. The nodes run that generation's rules until a later one is
	// accepted.
	// +optional
	AcceptedGeneration int64 `json:"acceptedGeneration,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=vku
// +kubebuilder:validation:XValidation:rule="has(self.spec.username) || self.metadata.name != 'default'",message="the default user is the operator's: set spec.username"

// ValkeyUser declares a Valkey ACL user: its password, and the keys, channels
// and commands it may use. The operator writes every user of a Valkey into an
// ACL file the servers load, so users survive restarts and are the same on
// every node.
// +kubebuilder:printcolumn:name="Valkey",type="string",JSONPath=".spec.valkeyRef.name"
// +kubebuilder:printcolumn:name="Username",type="string",JSONPath=".status.username"
// +kubebuilder:printcolumn:name="Secret",type="string",JSONPath=".status.secretName"
// +kubebuilder:printcolumn:name="Ready",type="string",JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
type ValkeyUser struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec ValkeyUserSpec `json:"spec"`
	// +optional
	Status ValkeyUserStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ValkeyUserList contains a list of ValkeyUser
type ValkeyUserList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ValkeyUser `json:"items"`
}

// Username is the ACL user's name: spec.username, or the ValkeyUser's name.
func (u *ValkeyUser) Username() string {
	if u.Spec.Username != "" {
		return u.Spec.Username
	}
	return u.Name
}
