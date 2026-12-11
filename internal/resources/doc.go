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

// Package resources builds the Kubernetes objects a Valkey consists of.
//
// The builders are pure: each takes the Valkey, and whatever else the object
// depends on, and returns the desired object. None reads from or writes to
// the API server, changes the Valkey, or returns an object that shares memory
// with it. Owner references, and how an object reaches the API server, are the
// caller's.
package resources
