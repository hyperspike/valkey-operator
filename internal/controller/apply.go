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

package controller

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
)

// fieldManager names the operator in the managedFields of what it applies.
const fieldManager = "valkey-operator"

// applyOwned server-side applies obj, the operator's desired copy of a
// child, and reports whether it had to be created.
//
// A blind Update replaces the whole object, so it strips what other
// controllers add to it: the deployment controller's revision annotation,
// the service controller's load-balancer-cleanup finalizer, a cloud
// provider's annotations. Each of them puts its field back, which bumps the
// resourceVersion, which the children's watch turns into another reconcile
// that strips it again, without end. Apply only touches the fields the
// operator sets, leaves the others alone, and writes nothing when they
// already match.
func (r *ValkeyReconciler) applyOwned(ctx context.Context, obj client.Object) (bool, error) {
	gvk, err := apiutil.GVKForObject(obj, r.Scheme)
	if err != nil {
		return false, err
	}
	// Existence, read from the metadata cache the children's watch fills.
	existing := &metav1.PartialObjectMetadata{}
	existing.SetGroupVersionKind(gvk)
	created := false
	if err := r.Get(ctx, client.ObjectKeyFromObject(obj), existing); err != nil {
		if !apierrors.IsNotFound(err) {
			return false, err
		}
		created = true
	}
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return false, err
	}
	u := &unstructured.Unstructured{Object: content}
	// The status is not the operator's to apply, and the zero timestamps
	// the typed struct carries are not fields it sets.
	unstructured.RemoveNestedField(u.Object, "status")
	unstructured.RemoveNestedField(u.Object, "metadata", "creationTimestamp")
	unstructured.RemoveNestedField(u.Object, "spec", "template", "metadata", "creationTimestamp")
	u.SetGroupVersionKind(gvk)
	if err := r.Apply(ctx, client.ApplyConfigurationFromUnstructured(u),
		client.FieldOwner(fieldManager), client.ForceOwnership); err != nil {
		return false, fmt.Errorf("applying %s %s: %w", gvk.Kind, client.ObjectKeyFromObject(obj), err)
	}
	return created, nil
}
