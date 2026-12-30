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

	certv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmetav1 "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/klog/v2"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

// The Valkey's children: each is built by internal/resources and applied. A
// function here does more only where an object that already exists must be
// looked at first.

// applyChild applies obj as a child of the Valkey, and reports whether that
// created or changed it. A creation raises an event.
func (r *ValkeyReconciler) applyChild(ctx context.Context, valkey *hyperv1.Valkey, obj client.Object) (controllerutil.OperationResult, error) {
	if err := controllerutil.SetControllerReference(valkey, obj, r.Scheme); err != nil {
		return controllerutil.OperationResultNone, err
	}
	op, err := r.applyOwned(ctx, obj)
	if err != nil {
		return op, err
	}
	if op != controllerutil.OperationResultNone {
		gvk, err := apiutil.GVKForObject(obj, r.Scheme)
		if err != nil {
			return op, err
		}
		log.FromContext(ctx).Info("applied", "kind", gvk.Kind, "object", klog.KObj(obj), "result", op)
		if op == controllerutil.OperationResultCreated {
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
				fmt.Sprintf("%s %s/%s is created", gvk.Kind, obj.GetNamespace(), obj.GetName()))
		}
	}
	return op, nil
}

func (r *ValkeyReconciler) upsertService(ctx context.Context, valkey *hyperv1.Valkey) error {
	if _, err := r.applyChild(ctx, valkey, resources.ClientService(valkey)); err != nil {
		return err
	}
	if resources.OperatorFailover(valkey) {
		// With sentinel, upsertSentinel writes <name>-replicas, to HAProxy.
		if _, err := r.applyChild(ctx, valkey, resources.ServerReplicasService(valkey)); err != nil {
			return err
		}
	}
	return nil
}

func (r *ValkeyReconciler) upsertServiceHeadless(ctx context.Context, valkey *hyperv1.Valkey) error {
	_, err := r.applyChild(ctx, valkey, resources.HeadlessService(valkey))
	return err
}

func (r *ValkeyReconciler) upsertMetricsService(ctx context.Context, valkey *hyperv1.Valkey) error {
	_, err := r.applyChild(ctx, valkey, resources.MetricsService(valkey))
	return err
}

func (r *ValkeyReconciler) upsertConfigMap(ctx context.Context, valkey *hyperv1.Valkey) error {
	cm, err := resources.ConfigMap(valkey, persistenceConf(valkey))
	if err != nil {
		return fmt.Errorf("rendering the ConfigMap: %w", err)
	}
	_, err = r.applyChild(ctx, valkey, cm)
	return err
}

func (r *ValkeyReconciler) upsertServiceAccount(ctx context.Context, valkey *hyperv1.Valkey) error {
	_, err := r.applyChild(ctx, valkey, resources.ServiceAccount(valkey))
	return err
}

// upsertServiceMonitor applies the ServiceMonitor. One of this name that the
// Valkey doesn't control is someone else's and is left alone, and the
// endpoints of an existing one are kept: the Valkey has no field for a scrape
// interval or relabeling, so people set those on the object. They are copied
// as the API server has them, not through the Go type, which would drop the
// fields of a newer CRD.
func (r *ValkeyReconciler) upsertServiceMonitor(ctx context.Context, valkey *hyperv1.Valkey) error {
	sm, err := r.applyConfiguration(resources.ServiceMonitor(valkey))
	if err != nil {
		return err
	}
	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(sm.GroupVersionKind())
	err = r.Get(ctx, client.ObjectKeyFromObject(sm), existing)
	if client.IgnoreNotFound(err) != nil {
		return err
	}
	if err == nil {
		if !metav1.IsControlledBy(existing, valkey) {
			return nil
		}
		endpoints, _, err := unstructured.NestedSlice(existing.Object, "spec", "endpoints")
		if err != nil {
			return fmt.Errorf("reading the endpoints of ServiceMonitor %s: %w", sm.GetName(), err)
		}
		if len(endpoints) > 0 {
			if err := unstructured.SetNestedSlice(sm.Object, endpoints, "spec", "endpoints"); err != nil {
				return err
			}
		}
	}
	_, err = r.applyChild(ctx, valkey, sm)
	return err
}

// upsertPodDisruptionBudget applies the budget. One that was there before the
// operator is adopted, and what a person set on it that the operator doesn't
// (an unhealthy pod eviction policy, say) stays. One another object controls
// is left alone, with an event: failing would stop every reconcile here,
// before the StatefulSet, the bootstrap and the balance.
func (r *ValkeyReconciler) upsertPodDisruptionBudget(ctx context.Context, valkey *hyperv1.Valkey) error {
	pdb := resources.PodDisruptionBudget(valkey)
	existing := &policyv1.PodDisruptionBudget{}
	err := r.Get(ctx, client.ObjectKeyFromObject(pdb), existing)
	if client.IgnoreNotFound(err) != nil {
		return err
	}
	if err == nil {
		switch owner := metav1.GetControllerOf(existing); {
		case owner != nil && !metav1.IsControlledBy(existing, valkey):
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "Skipped", "Skip", "%s",
				fmt.Sprintf("PodDisruptionBudget %s/%s is controlled by %s, leaving it alone",
					valkey.Namespace, valkey.Name, owner.Name))
			return nil
		case owner == nil:
			r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Adopted", "Adopt", "%s",
				fmt.Sprintf("PodDisruptionBudget %s/%s is adopted", valkey.Namespace, valkey.Name))
		}
		if existing.Spec.MinAvailable != nil {
			// A budget can't carry both, and apply doesn't remove a field
			// that isn't the operator's, so swap them first.
			patch := client.MergeFrom(existing.DeepCopy())
			existing.Spec.MinAvailable = nil
			existing.Spec.MaxUnavailable = pdb.Spec.MaxUnavailable
			if err := r.Patch(ctx, existing, patch); err != nil {
				return fmt.Errorf("removing minAvailable from PodDisruptionBudget %s: %w", pdb.Name, err)
			}
		}
	}
	_, err = r.applyChild(ctx, valkey, pdb)
	return err
}

// upsertSecret returns the Valkey's password, creating the Secret that holds
// it if the user names none. An existing one is never written again: its
// password is the cluster's.
func (r *ValkeyReconciler) upsertSecret(ctx context.Context, valkey *hyperv1.Valkey) (string, error) {
	if valkey.Spec.ServicePassword != nil {
		return r.getServicePassword(ctx, valkey)
	}
	secret := &corev1.Secret{}
	err := r.Get(ctx, client.ObjectKeyFromObject(valkey), secret)
	if err == nil {
		return string(secret.Data["password"]), nil
	}
	if !apierrors.IsNotFound(err) {
		return "", err
	}
	password, err := randString(16)
	if err != nil {
		return "", err
	}
	secret = resources.PasswordSecret(valkey, password)
	if err := controllerutil.SetControllerReference(valkey, secret, r.Scheme); err != nil {
		return "", err
	}
	// Create, not apply: should the Secret have appeared since the read,
	// this must fail rather than replace its password.
	if err := r.Create(ctx, secret); err != nil {
		return "", fmt.Errorf("creating the password Secret: %w", err)
	}
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Created", "Create", "%s",
		fmt.Sprintf("Secret %s/%s is created", valkey.Namespace, valkey.Name))
	return password, nil
}

func (r *ValkeyReconciler) upsertCertificate(ctx context.Context, valkey *hyperv1.Valkey) error {
	r.warnIssuerKind(ctx, valkey, "spec.issuerRef", resources.ServerIssuerRef(valkey))
	global, err := r.loadGlobal(ctx, valkey)
	if err != nil {
		return err
	}
	var domains []string
	if global != nil {
		// Every member's nodes, by the clusterset names they announce.
		for _, m := range global.spec.Members {
			domains = append(domains, "*."+resources.HeadlessDomain(valkey, m.Name, global.spec.ClusterSetDomain))
		}
	}
	op, err := r.applyChild(ctx, valkey, resources.Certificate(valkey, domains...))
	if err != nil {
		return err
	}
	if op == controllerutil.OperationResultUpdated {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Updated", "Update", "%s",
			fmt.Sprintf("Certificate %s/%s is updated", valkey.Namespace, valkey.Name))
	}
	return nil
}

func (r *ValkeyReconciler) upsertProxyCertificate(ctx context.Context, valkey *hyperv1.Valkey) error {
	if ea := valkey.Spec.ExternalAccess; ea != nil && ea.IssuerRef != nil {
		r.warnIssuerKind(ctx, valkey, "spec.externalAccess.issuerRef", resources.ToIssuerReference(ea.IssuerRef))
	}
	_, err := r.applyChild(ctx, valkey, resources.ProxyCertificate(valkey))
	return err
}

// warnIssuerKind flags an issuerRef without a kind that names a ClusterIssuer
// but no Issuer. cert-manager reads an empty kind as Issuer, unlike the
// deprecated certIssuerType, which defaults to ClusterIssuer, so swapping
// certIssuer for issuerRef without a kind leaves the certificate unissued.
func (r *ValkeyReconciler) warnIssuerKind(ctx context.Context, valkey *hyperv1.Valkey, field string, ref cmetav1.IssuerReference) {
	if ref.Kind != "" || (ref.Group != "" && ref.Group != certv1.SchemeGroupVersion.Group) {
		return
	}
	err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: ref.Name}, &certv1.Issuer{})
	if !apierrors.IsNotFound(err) {
		return
	}
	err = r.Get(ctx, types.NamespacedName{Name: ref.Name}, &certv1.ClusterIssuer{})
	if apierrors.IsForbidden(err) {
		// An operator limited to some namespaces can't look.
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "IssuerKind", "Reconcile", "%s",
			fmt.Sprintf("%s.name %q has no kind, so cert-manager looks for an Issuer in %s, and there is none; if it names a ClusterIssuer, set %s.kind: ClusterIssuer",
				field, ref.Name, valkey.Namespace, field))
		return
	}
	if err != nil {
		return
	}
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "IssuerKind", "Reconcile", "%s",
		fmt.Sprintf("%s.name %q has no kind, so cert-manager looks for an Issuer in %s, but only a ClusterIssuer of that name exists; set %s.kind: ClusterIssuer",
			field, ref.Name, valkey.Namespace, field))
}

func (r *ValkeyReconciler) upsertExternalAccessLBSvc(ctx context.Context, valkey *hyperv1.Valkey) error {
	keep := map[string]bool{}
	for i := range int(resources.ShardCount(valkey)) {
		svc := resources.ExternalService(valkey, i)
		keep[svc.Name] = true
		if _, err := r.applyChild(ctx, valkey, svc); err != nil {
			return err
		}
	}
	return r.pruneExternalAccessLBSvcs(ctx, valkey, keep)
}

// pruneExternalAccessLBSvcs deletes the per-node external Services the Valkey
// owns that are not in keep: all of them once external access is off or is
// a Proxy, the ones past the last shard after a scale-down. Left behind, a
// LoadBalancer goes on exposing the pods (GHSA-pmfq-qwwp-r9p7).
func (r *ValkeyReconciler) pruneExternalAccessLBSvcs(ctx context.Context, valkey *hyperv1.Valkey, keep map[string]bool) error {
	list := &metav1.PartialObjectMetadataList{}
	list.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("ServiceList"))
	if err := r.List(ctx, list, client.InNamespace(valkey.Namespace),
		client.MatchingLabels(resources.ComponentSelector(valkey, resources.ValkeyExternal))); err != nil {
		return err
	}
	for i := range list.Items {
		svc := &list.Items[i]
		if keep[svc.Name] || !metav1.IsControlledBy(svc, valkey) {
			continue
		}
		svc.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Service"))
		if err := r.deleteChild(ctx, valkey, svc); err != nil {
			return err
		}
	}
	return nil
}

// deleteExternalAccessProxy deletes the Envoy proxy the Valkey owns: its
// Deployment, its LoadBalancer Service, its config Secret and its Certificate.
func (r *ValkeyReconciler) deleteExternalAccessProxy(ctx context.Context, valkey *hyperv1.Valkey) error {
	for _, gvk := range []schema.GroupVersionKind{
		appsv1.SchemeGroupVersion.WithKind("Deployment"),
		corev1.SchemeGroupVersion.WithKind("Service"),
		corev1.SchemeGroupVersion.WithKind("Secret"),
		certv1.SchemeGroupVersion.WithKind("Certificate"),
	} {
		obj := &metav1.PartialObjectMetadata{}
		obj.SetGroupVersionKind(gvk)
		err := r.Get(ctx, types.NamespacedName{Namespace: valkey.Namespace, Name: valkey.Name + "-proxy"}, obj)
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !metav1.IsControlledBy(obj, valkey) {
			continue // someone else's object that happens to share the name
		}
		if err := r.deleteChild(ctx, valkey, obj); err != nil {
			return err
		}
	}
	return nil
}

// deleteChild deletes obj, a child of the Valkey the spec no longer asks for,
// and raises an event.
func (r *ValkeyReconciler) deleteChild(ctx context.Context, valkey *hyperv1.Valkey, obj *metav1.PartialObjectMetadata) error {
	uid := obj.GetUID()
	err := r.Delete(ctx, obj, client.Preconditions{UID: &uid})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	kind := obj.GetObjectKind().GroupVersionKind().Kind
	log.FromContext(ctx).Info("deleted", "kind", kind, "object", klog.KObj(obj))
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Deleted", "Delete", "%s",
		fmt.Sprintf("%s %s/%s is deleted", kind, obj.GetNamespace(), obj.GetName()))
	return nil
}

func (r *ValkeyReconciler) upsertExternalAccessProxySvc(ctx context.Context, valkey *hyperv1.Valkey) error {
	_, err := r.applyChild(ctx, valkey, resources.ProxyService(valkey))
	return err
}

func (r *ValkeyReconciler) upsertExternalAccessProxySecret(ctx context.Context, valkey *hyperv1.Valkey) error {
	var password, upstream string
	if !valkey.Spec.AnonymousAuth {
		// Clients use the Valkey's password; the proxy reaches the pods
		// with the one they run with, which differs during a rotation.
		var err error
		if password, err = r.GetPassword(ctx, valkey); err != nil {
			return err
		}
		if upstream, err = r.clusterPassword(ctx, valkey); err != nil {
			return err
		}
	}
	_, err := r.applyChild(ctx, valkey, resources.ProxySecret(valkey, password, upstream))
	return err
}

func (r *ValkeyReconciler) upsertExternalAccessProxyDeployment(ctx context.Context, valkey *hyperv1.Valkey) error {
	deploy := resources.ProxyDeployment(valkey)
	existing := &appsv1.Deployment{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(deploy), existing); err == nil {
		// The selector is immutable; keep the live one and make sure the
		// pod template still matches it.
		deploy.Spec.Selector = existing.Spec.Selector
		deploy.Spec.Template.Labels = resources.MergeLabels(deploy.Spec.Template.Labels, existing.Spec.Selector.MatchLabels)
	} else if !apierrors.IsNotFound(err) {
		return err
	}
	_, err := r.applyChild(ctx, valkey, deploy)
	return err
}
