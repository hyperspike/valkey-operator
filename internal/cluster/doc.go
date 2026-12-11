/*
Copyright 2024 Dan Molik.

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

// Package cluster is the operator's side of the Valkey cluster protocol: what
// the nodes report (Observe), what should happen about it (the planners), and
// the commands that make it happen (Conn).
//
// The planners (PlanMeets, StaleIDs, ReplicasToPromote, SelectPrimaries,
// PlanReshard, AssignReplicas, ...) are pure: they take the nodes of a
// Snapshot and return what to do, so they are tested without a server. The
// package knows nothing of Kubernetes: the caller tells it which pods there
// are and how to dial them.
package cluster
