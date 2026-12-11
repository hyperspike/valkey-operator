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
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/util/csaupgrade"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

// fieldManager names the operator in the managedFields of everything it
// writes (see SetupWithManager).
const fieldManager = "valkey-operator"

// legacyFieldManagers are the field managers operators before server-side
// apply wrote the children as. Create and Update name no manager, so the API
// server takes it from the user agent: the binary's name, "manager".
var legacyFieldManagers = sets.New("manager")

// applyOwned server-side applies obj, the operator's desired copy of a
// child, and reports whether that created or changed it.
//
// A blind Update replaces the whole object, so it strips what other
// controllers add to it: the deployment controller's revision annotation,
// the service controller's load-balancer-cleanup finalizer, a cloud
// provider's annotations. Each of them puts its field back, which bumps the
// resourceVersion, which the children's watch turns into another reconcile
// that strips it again, without end. Apply only touches the fields the
// operator sets, leaves the others alone, and writes nothing when they
// already match.
func (r *ValkeyReconciler) applyOwned(ctx context.Context, obj client.Object) (controllerutil.OperationResult, error) {
	const none = controllerutil.OperationResultNone
	gvk, err := apiutil.GVKForObject(obj, r.Scheme)
	if err != nil {
		return none, err
	}
	// Existence, read live: the children are in UncachedObjects, so this
	// is a GET to the API server, as every read of them is (#404).
	existing := &metav1.PartialObjectMetadata{}
	existing.SetGroupVersionKind(gvk)
	op := controllerutil.OperationResultCreated
	if err := r.Get(ctx, client.ObjectKeyFromObject(obj), existing); err != nil {
		if !apierrors.IsNotFound(err) {
			return none, err
		}
	} else {
		op = controllerutil.OperationResultUpdated
		if err := r.adoptLegacyFields(ctx, existing); err != nil {
			return none, err
		}
	}
	u, err := r.applyConfiguration(obj)
	if err != nil {
		return none, err
	}
	if err := r.Apply(ctx, client.ApplyConfigurationFromUnstructured(u),
		client.FieldOwner(fieldManager), client.ForceOwnership); err != nil {
		return none, fmt.Errorf("applying %s %s: %w", gvk.Kind, client.ObjectKeyFromObject(obj), err)
	}
	if op == controllerutil.OperationResultUpdated && u.GetResourceVersion() == existing.GetResourceVersion() {
		op = none
	}
	return op, nil
}

// applyConfiguration returns obj as the fields to apply: those the operator
// sets.
func (r *ValkeyReconciler) applyConfiguration(obj client.Object) (*unstructured.Unstructured, error) {
	gvk, err := apiutil.GVKForObject(obj, r.Scheme)
	if err != nil {
		return nil, err
	}
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return nil, err
	}
	u := &unstructured.Unstructured{Object: content}
	// The status is not the operator's to apply, and the zero timestamps
	// the typed struct carries are not fields it sets.
	unstructured.RemoveNestedField(u.Object, "status")
	unstructured.RemoveNestedField(u.Object, "metadata", "creationTimestamp")
	unstructured.RemoveNestedField(u.Object, "spec", "template", "metadata", "creationTimestamp")
	u.SetGroupVersionKind(gvk)
	return u, nil
}

// adoptLegacyFields hands the fields an operator before server-side apply
// wrote to the operator's apply manager. Left with the old manager, they
// stay owned by it, and apply only shares them: a field the operator stops
// setting (an annotation removed from the spec, the proxy's TLS volume) was
// never removed.
//
// "manager" is also the default name of every kubebuilder controller, and
// its fields on the same object can't be told apart from the old
// operator's. So the adoption happens once, before the operator's first
// apply to the object: afterwards the operator's fields are its own, and
// whatever another "manager" writes is left with it. At worst that other
// controller sees one of its fields removed once, at the upgrade, and puts
// it back; it is never removed again.
func (r *ValkeyReconciler) adoptLegacyFields(ctx context.Context, obj *metav1.PartialObjectMetadata) error {
	for _, f := range obj.GetManagedFields() {
		if f.Manager == fieldManager && f.Operation == metav1.ManagedFieldsOperationApply {
			return nil
		}
	}
	patch, err := csaupgrade.UpgradeManagedFieldsPatch(obj, legacyFieldManagers, fieldManager)
	if err != nil || patch == nil {
		return err
	}
	if err := r.Patch(ctx, obj, client.RawPatch(types.JSONPatchType, patch)); err != nil {
		return fmt.Errorf("adopting the fields of %s %s: %w", obj.Kind, client.ObjectKeyFromObject(obj), err)
	}
	return nil
}
